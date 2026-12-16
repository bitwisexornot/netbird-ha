package internal

import "github.com/bitwisexornot/netbranch/client/internal/stdnet"

func (e *Engine) newStdNet() *stdnet.Net {
	return stdnet.NewNetWithDiscover(e.clientCtx, e.mobileDep.IFaceDiscover, e.config.IFaceBlackList, e.wgDetector)
}
