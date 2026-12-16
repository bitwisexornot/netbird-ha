package instance

import (
	"net/http"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"

	nbinstance "github.com/bitwisexornot/netbranch/management/server/instance"
	"github.com/bitwisexornot/netbranch/shared/management/http/api"
	"github.com/bitwisexornot/netbranch/shared/management/http/util"
)

type handler struct {
	instanceManager nbinstance.Manager
}

// AddVersionEndpoint registers the authenticated version endpoint.
func AddVersionEndpoint(instanceManager nbinstance.Manager, router *mux.Router) {
	h := &handler{
		instanceManager: instanceManager,
	}

	router.HandleFunc("/instance/version", h.getVersionInfo).Methods("GET", "OPTIONS")
}

// This endpoint requires authentication.
func (h *handler) getVersionInfo(w http.ResponseWriter, r *http.Request) {
	versionInfo, err := h.instanceManager.GetVersionInfo(r.Context())
	if err != nil {
		log.WithContext(r.Context()).Errorf("failed to get version info: %v", err)
		util.WriteErrorResponse("failed to get version info", http.StatusInternalServerError, w)
		return
	}

	resp := api.InstanceVersionInfo{
		ManagementCurrentVersion:  versionInfo.CurrentVersion,
		ManagementUpdateAvailable: versionInfo.ManagementUpdateAvailable,
	}

	if versionInfo.DashboardVersion != "" {
		resp.DashboardAvailableVersion = &versionInfo.DashboardVersion
	}

	if versionInfo.ManagementVersion != "" {
		resp.ManagementAvailableVersion = &versionInfo.ManagementVersion
	}

	util.WriteJSONObject(r.Context(), w, resp)
}
