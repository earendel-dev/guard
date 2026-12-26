# Validation

Run these checks at the repository root with the dependencies listed in
[the build guide](DEVELOPMENT_BUILD.md).

    go mod verify
    go test ./core/... ./cmd/...
    go vet ./core/... ./cmd/...
    python3 -m unittest discover -s tests -v
    python3 tools/check_repository.py
    npm --prefix ui ci --ignore-scripts
    npm --prefix ui run build
    npm --prefix ui test

See the [CI workflow](../.github/workflows/ci.yml) for browser, isolation,
race and desktop checks. Record skipped tests separately. Synthetic fixtures
do not establish physical device compatibility or rule out spyware.
