package policy

import "testing"

func TestAPKReadSelectors(t *testing.T) {
	for _, name := range []string{"com.example", "android"} {
		if _, err := PackagePathsArgs("FIXTURE", name); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"com.a;id", "-a", "com.a\nroot", "com.a b", "$(id)"} {
		if _, err := PackagePathsArgs("FIXTURE", name); err == nil {
			t.Fatal("accepted", name)
		}
	}
	for _, source := range []string{
		"/data/app/~~abc==/com.example-abc==/base.apk", "/system/app/Example/Example.apk",
		"/system/framework/framework-res.apk", "/system/vendor/app/Example/Example.apk",
		"/apex/com.android.permission/priv-app/PermissionController/PermissionController.apk",
		"/apex/com.example.runtime@17/app/Synthetic@MASTER/Synthetic.apk",
	} {
		if _, err := APKArgs("FIXTURE", source); err != nil {
			t.Fatal(err)
		}
	}
	for _, source := range []string{
		"/data/app/../system.apk", "/data/app/a;id.apk", "/data/app/a b.apk", "/data/app/a\n.apk", "/data/app/$(id).apk",
		"/data/local/tmp/a.apk", "/proc/self/a.apk", "/data/app//a.apk", "/system/framework/example.apk",
		"/system/vendor/etc/example.apk", "/system/vendor/app/../../etc/example.apk",
		"/apex/com.example.runtime/etc/Synthetic.apk", "/apex/com.example.runtime/priv-app/../Synthetic.apk",
		"/apex/com.example.runtime@x/app/Synthetic.apk", "/apex/com.example.runtime/priv-app-extra/Synthetic.apk",
	} {
		if _, err := APKArgs("FIXTURE", source); err == nil {
			t.Fatal("accepted", source)
		}
	}
	if _, err := APKArgs("x;id", "/data/app/a.apk"); err == nil {
		t.Fatal("serial injection")
	}
}

func TestBoundedOverlaySelector(t *testing.T) {
	for _, path := range []string{"/product/overlay/Fixture.apk", "/vendor/overlay/Test_1.apk", "/system_ext/overlay/Example/Ui-v2.apk"} {
		args, err := OverlayAPKArgs("FIXTURE", path, path)
		if err != nil || len(args) != 7 || args[4] != "if="+path || args[6] != "count=513" {
			t.Fatal(args, err)
		}
		if _, err = APKStreamArgs("FIXTURE", path); err == nil {
			t.Fatal("unbounded overlay")
		}
		if _, err = OverlayAPKArgs("FIXTURE", "/product/overlay/Other.apk", path); err == nil {
			t.Fatal("mismatched claim")
		}
		if _, err = OverlayAPKArgs("bad;id", path, path); err == nil {
			t.Fatal("invalid device")
		}
	}
	for _, path := range []string{"/data/overlay/X.apk", "/product/overlay/../X.apk", "/vendor/overlay/.hidden.apk", "/system_ext/overlay/X/X/X.apk", "/vendor/overlay/A;id.apk", "/product/overlay//X.apk", "/product/overlay/X.apk\n", "/product/overlay/$(id).apk"} {
		if _, err := OverlayAPKArgs("FIXTURE", path, path); err == nil {
			t.Fatal(path)
		}
	}
}
