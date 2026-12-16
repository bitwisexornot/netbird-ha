// epoch_lock_linux.go|shared/auth/jwt/epoch_lock_linux.go|rev 4.1.0

package jwt

import "golang.org/x/sys/unix"

// Keep the inode in place. The kernel releases the exclusive lock on exit,
// including an unclean shutdown. Reject links and untrusted state.
func acquireEpochLock(path string) (func(), error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrEpoch
	}
	release := func() { _ = unix.Close(fd) }
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Nlink != 1 ||
		st.Uid != uint32(unix.Geteuid()) || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		release()
		return nil, ErrEpoch
	}
	return release, nil
}
