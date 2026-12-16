package channel

import (
	"net/http"

	"github.com/gorilla/mux"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map/update_channel"
	"github.com/bitwisexornot/netbranch/management/server/account"
	"github.com/bitwisexornot/netbranch/management/server/http/testing/testing_tools"
)

// BuildApiBlackBoxWithRouters builds the API like BuildApiBlackBoxWithDBState, laid out the
// way BaseServer serves it: the shared middleware runs on the returned root router and the
// API sits on a /api subrouter without it. A handler mounted on apiRouter is authenticated by
// the root router. Register handlers before serving requests.
func BuildApiBlackBoxWithRouters(t testing_tools.TB, sqlFile string) (root http.Handler, apiRouter *mux.Router, am account.Manager) {
	t.Helper()
	_, am, apiMiddleware, register := buildTestAPI(t, sqlFile, update_channel.NewPeersUpdateManager(nil))

	rootRouter := mux.NewRouter()
	rootRouter.Use(apiMiddleware...)
	apiRouter = rootRouter.PathPrefix("/api").Subrouter()
	register(apiRouter)
	return rootRouter, apiRouter, am
}
