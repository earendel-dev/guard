package storage

import "golang.org/x/sys/windows"

// AvailableBytes reports the free space accessible to the current user.
func AvailableBytes(path string) (uint64, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var available uint64
	err = windows.GetDiskFreeSpaceEx(name, &available, nil, nil)
	return available, err
}
