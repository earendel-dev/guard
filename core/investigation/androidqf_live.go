package investigation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
)

type androidQFLiveCaptureKey struct{}

type androidQFLiveModuleResult struct {
	Issue       string                        `json:"issue,omitempty"`
	Module      process.AndroidQFModule       `json:"module"`
	Status      string                        `json:"status"`
	PackageGaps *process.AndroidQFPackageGaps `json:"package_gaps,omitempty"`
	FileScope   *process.AndroidQFFileScope   `json:"file_scope,omitempty"`
}

type androidQFLiveCapture struct {
	Serial  string
	Modules []androidQFLiveModuleResult
	Stopped bool
}

// CollectAndroidQFProperties gives the original engine a single fixed USB
// read, then uses the same signed preservation pipeline as AndroidQF imports.
func (s *Service) CollectAndroidQFProperties(parent context.Context, serial string, consent bool) (string, error) {
	return s.collectAndroidQFLive(parent, serial, consent, []process.AndroidQFModule{process.AndroidQFProperties})
}

// CollectAndroidQFMetadata preserves the approved module exports together.
// Each module has its own acquisition manifest.
func (s *Service) CollectAndroidQFMetadata(parent context.Context, serial string, consent bool) (string, error) {
	return s.collectAndroidQFLive(parent, serial, consent, androidQFMetadataModules())
}

func androidQFMetadataModules() []process.AndroidQFModule {
	return []process.AndroidQFModule{
		process.AndroidQFProperties, process.AndroidQFSettings, process.AndroidQFProcesses,
		process.AndroidQFSELinux, process.AndroidQFServices, process.AndroidQFMounts,
		process.AndroidQFRoot, process.AndroidQFLogcat, process.AndroidQFDumpsys, process.AndroidQFEnvironment,
		process.AndroidQFFiles, process.AndroidQFPackages,
	}
}

func (s *Service) collectAndroidQFLive(parent context.Context, serial string, consent bool, modules []process.AndroidQFModule) (string, error) {
	if !consent {
		return "", errors.New("explicit owner authorization for the AndroidQF metadata read is required")
	}
	if _, err := policy.Args(serial, policy.Properties); err != nil {
		return "", err
	}
	progress := "COLLECTING_ANDROIDQF_METADATA"
	if len(modules) == 1 {
		progress = "COLLECTING_ANDROIDQF_PROPERTIES"
	}
	return s.offlineSession(parent, progress, func(ctx context.Context) (*model.Report, string, error) {
		cfg := s.config
		if cfg.AndroidQF == "" || cfg.PythonSandbox == nil || !process.AndroidQFSupported() {
			return nil, "", errors.New("reviewed AndroidQF and its Linux sandbox must be configured")
		}
		release, err := configuration.Hold(ctx, cfg.ConfigPath, cfg.ConfigSHA256)
		if err != nil {
			return nil, "", err
		}
		defer release()
		if err := checkRequiredModules(ctx, cfg); err != nil {
			return nil, "", err
		}
		b, err := broker.New(cfg.ADB, cfg.ADBSHA256)
		if err != nil {
			return nil, "", err
		}
		read := func(ctx context.Context, operation policy.Operation) process.Result {
			devices, err := b.Devices(ctx)
			if err != nil {
				return process.Result{Err: err}
			}
			for _, device := range devices {
				if device.Serial == serial && device.State == "device" {
					if _, files := policy.AndroidQFFileRoot(operation); files || policy.AndroidQFPackageRead(operation) {
						return b.ReadAndroidQFMetadata(ctx, serial, operation)
					}
					switch operation {
					case policy.Properties:
						return b.Read(ctx, serial, operation)
					case policy.AndroidQFServices, policy.AndroidQFSELinux, policy.AndroidQFMounts, policy.AndroidQFProcMounts,
						policy.AndroidQFLogcat, policy.AndroidQFLogcatOld, policy.AndroidQFDumpsys, policy.AndroidQFEnvironment:
						return b.ReadAndroidQFMetadata(ctx, serial, operation)
					default:
						if _, rootLookup := policy.AndroidQFRootBinaryName(operation); rootLookup {
							return b.ReadAndroidQFMetadata(ctx, serial, operation)
						}
						return b.ReadExtended(ctx, serial, operation)
					}
				}
			}
			return process.Result{Err: errors.New("the selected device is no longer connected and authorized")}
		}
		var source string
		var acquisitionErr error
		capture := androidQFLiveCapture{Serial: serial}
		for _, module := range modules {
			if ctx.Err() != nil {
				capture.Modules = append(capture.Modules, androidQFLiveModuleResult{Module: module, Status: "NOT_RUN"})
				continue
			}
			switch module {
			case process.AndroidQFDumpsys:
				s.progressTo("COLLECTING_ANDROIDQF_DIAGNOSTICS")
			case process.AndroidQFFiles:
				s.progressTo("COLLECTING_ANDROIDQF_SYSTEM_PATHS")
			case process.AndroidQFPackages:
				s.progressTo("COLLECTING_ANDROIDQF_PACKAGES")
			}
			var coverage process.AndroidQFCoverage
			output, cleanup, moduleErr := process.CaptureAndroidQFModuleWithCoverage(ctx, *cfg.PythonSandbox, cfg.AndroidQF, cfg.Python, cfg.PythonSHA256, module, read, &coverage)
			acquisitionErr = errors.Join(acquisitionErr, moduleErr)
			status := "FAILED"
			if ctx.Err() != nil && output == "" {
				status = "CANCELLED"
			}
			if output != "" {
				defer cleanup()
				if len(modules) == 1 {
					source = output
				} else {
					if source == "" {
						source, err = os.MkdirTemp(filepath.Dir(filepath.Dir(output)), "guard-androidqf-case-")
						if err != nil {
							return nil, "", err
						}
						defer os.RemoveAll(source)
					}
					if err := os.Rename(output, filepath.Join(source, string(module))); err != nil {
						return nil, "", err
					}
				}
				status = "COMPLETED"
				if moduleErr != nil {
					status = "PARTIAL"
				}
			}
			outcome := androidQFLiveModuleResult{Module: module, Status: status, PackageGaps: coverage.PackageGaps, FileScope: coverage.FileScope}
			if moduleErr != nil {
				switch {
				case coverage.TimedOut || errors.Is(moduleErr, context.DeadlineExceeded):
					outcome.Issue = "READ_TIMEOUT"
				case coverage.Truncated:
					outcome.Issue = "TRANSPORT_LIMIT"
				case coverage.Diagnostics:
					outcome.Issue = "DUMP_DIAGNOSTICS"
				case coverage.PackageGaps != nil && coverage.PackageGaps.OwnerOnly:
					outcome.Issue = "OWNER_ONLY"
				}
			}
			capture.Modules = append(capture.Modules, outcome)
		}
		if source == "" {
			return nil, "", errors.Join(acquisitionErr, ctx.Err())
		}
		if parent.Err() == nil && ctx.Err() != nil {
			// Explicit cancellation stops collection and analysis. Keep any
			// completed original exports in a bounded preservation pass.
			capture.Stopped = true
			var stop context.CancelFunc
			ctx, stop = context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer stop()
		}
		s.progressTo("IMPORTING_ANDROIDQF")
		return ImportAndroidQF(context.WithValue(ctx, androidQFLiveCaptureKey{}, capture), cfg, source, true)
	})
}
