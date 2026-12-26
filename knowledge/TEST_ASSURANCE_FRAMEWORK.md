# Assurance framework

Each claim must identify scope, code, validation method, observed outcome and limitations. Distinguish PASSED, FAILED, SKIPPED, BLOCKED, NOT_TESTED and NOT_APPLICABLE. Statement coverage is not branch coverage; a successful build is not a verified release. Synthetic fixture tests and physical device checks are separate. Third-party binaries and IOC freshness need their own records. Keep security gate failures visible even when a usable development executable exists.
