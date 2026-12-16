//go:build !darwin || ios

package systemops

// refreshUnderlay has nothing to do here: these platforms resolve the
// physical path per connection or route NetBranch's own traffic by fwmark.
func (r *SysOps) refreshUnderlay(bool) error {
	return nil
}
