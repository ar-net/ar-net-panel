// Package api implements the panel HTTP API (/api/v1), static SPA and agent API stub.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/ar-net/ar-net-panel/server/internal/agentapi"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/cmdsign"
	"github.com/ar-net/ar-net-panel/server/internal/config"
	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
	"github.com/ar-net/ar-net-panel/server/internal/notify"
	"github.com/ar-net/ar-net-panel/server/internal/pki"
	"github.com/ar-net/ar-net-panel/server/internal/remotedesk"
	"github.com/ar-net/ar-net-panel/server/internal/secretbox"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// Security/session constants.
const (
	SessionIdle        = 15 * time.Minute
	SessionAbsolute    = 8 * time.Hour
	PreMFASessionTTL   = 5 * time.Minute
	MaxFailedAttempts  = 5
	LockoutDuration    = 15 * time.Minute
	MaxBodyBytes       = 1 << 20
	AllowlistCacheTTL  = 30 * time.Second
	RecoveryCodesCount = 10
)

// Server holds dependencies.
type Server struct {
	Cfg        *config.Config
	Store      *store.Store
	Audit      *audit.Logger
	Box        *secretbox.Box
	Version    string
	Static     fs.FS
	PanelGuard *ipallow.Guard
	AgentGuard *ipallow.Guard
	Agents     *agentapi.Handler
	CA         *pki.CA
	CmdSigner  *cmdsign.Signer
	Remote     *remotedesk.Hub
	Notify     *notify.Dispatcher
	trusted    *ipallow.Matcher
	health     *ipallow.Matcher
	loginRL    *auth.RateLimiter
	apiRL      *auth.RateLimiter
	denyLogRL  *auth.RateLimiter
	now        func() time.Time
}

// New wires the server.
func New(cfg *config.Config, st *store.Store, box *secretbox.Box, static fs.FS, version string) *Server {
	s := &Server{
		Cfg: cfg, Store: st, Audit: &audit.Logger{DB: st.DB}, Box: box, Static: static, Version: version,
		Remote:  remotedesk.NewHub(),
		trusted: ipallow.NewMatcher(cfg.TrustedProxies),
		health:  ipallow.NewMatcher(cfg.HealthAllowedFrom),
		loginRL: auth.NewRateLimiter(5, time.Minute),
		// Remote desktop (frame poll + mouse input) easily exceeds a few hundred req/min.
		apiRL:     auth.NewRateLimiter(3600, time.Minute),
		denyLogRL: auth.NewRateLimiter(1, time.Minute),
		now:       time.Now,
	}
	s.Agents = agentapi.New(st.DB, nil, s.trusted, version)
	s.Agents.Remote = s.Remote
	s.Agents.Relay = remotedesk.NewRelayRegistry()
	if cfg != nil {
		s.Agents.DistDir = cfg.AgentDistDir
		s.Agents.UploadDir = cfg.UploadDir
		s.Agents.RelayEnabled = cfg.RelayEnabled
	}
	s.PanelGuard = ipallow.NewGuard(func(ctx context.Context) ([]netip.Prefix, error) { return st.AllowPrefixes(ctx, "panel") }, AllowlistCacheTTL, s.trusted)
	s.AgentGuard = ipallow.NewGuard(func(ctx context.Context) ([]netip.Prefix, error) { return st.AllowPrefixes(ctx, "agent") }, AllowlistCacheTTL, s.trusted)
	s.PanelGuard.OnDeny = s.logDeny("panel")
	s.AgentGuard.OnDeny = s.logDeny("agent")
	s.Notify = &notify.Dispatcher{DB: st.DB, Box: box}
	return s
}

func (s *Server) logDeny(scope string) func(r *http.Request, ip netip.Addr, reason string) {
	return func(r *http.Request, ip netip.Addr, reason string) {
		slog.Warn("ip denied", "scope", scope, "ip", ip.String(), "reason", reason, "path", r.URL.Path)
		if !s.denyLogRL.Allow(scope + ip.String()) {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Audit.Record(ctx, audit.Entry{ActorType: "system", ActorID: "ipallow", IP: ip.String(), Action: "ip_allowlist.denied",
			ObjectType: "scope", ObjectID: scope, Result: "denied", Details: map[string]any{"reason": reason, "path": trunc(r.URL.Path, 200)}})
	}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// PanelHandler returns the main (panel) handler.
func (s *Server) PanelHandler() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)
	r.Get("/healthz", s.handleHealth)
	// Public product docs (no login, no IP allowlist) — read-only embedded HTML/CSS/fonts.
	pub := s.spa()
	r.Handle("/dokumentacja", pub)
	r.Handle("/dokumentacja/", pub)
	r.Handle("/dokumentacja.html", pub)
	r.Handle("/changelog", pub)
	r.Handle("/changelog/", pub)
	r.Handle("/changelog.html", pub)
	r.Handle("/sygnalista", pub)
	r.Handle("/sygnalista/", pub)
	r.Handle("/sygnalista.html", pub)
	r.Handle("/whistleblower", pub)
	r.Handle("/whistleblower/", pub)
	r.Handle("/baza-wiedzy", pub)
	r.Handle("/baza-wiedzy/", pub)
	r.Handle("/kb", pub)
	r.Handle("/kb/", pub)
	r.Handle("/docs-public.css", pub)
	r.Handle("/docs-public.js", pub)
	r.Handle("/favicon.svg", pub)
	r.Handle("/fonts/*", pub)
	// Public whistleblower API — no login, no IP allowlist (compliance channel).
	r.Route("/api/v1/public", func(r chi.Router) {
		r.Use(noStore)
		r.Use(s.rateLimitAPI)
		r.Get("/whistleblower/policy", s.handleWhistleblowerPublicPolicy)
		r.Post("/whistleblower/reports", s.handleWhistleblowerPublicSubmit)
		r.Get("/helpdesk/kb", s.handleHDPublicKBList)
		r.Get("/helpdesk/kb/categories", s.handleHDPublicKBCategories)
		r.Get("/helpdesk/kb/{id}", s.handleHDPublicKBGet)
		r.Post("/helpdesk/kb/{id}/rate", s.handleHDPublicKBRate)
	})
	r.Group(func(r chi.Router) {
		r.Use(s.PanelGuard.Middleware)
		r.Use(s.rateLimitAPI)
		r.Route("/api/v1", func(r chi.Router) {
			r.Use(noStore)
			r.Post("/auth/login", s.handleLogin)
			// Mobile assistant (no panel session — enrollment token or known device_id).
			r.Post("/mobile/public/enroll", s.handleMobilePublicEnroll)
			r.Post("/mobile/public/heartbeat", s.handleMobilePublicHeartbeat)
			r.Post("/mobile/public/commands/{id}/ack", s.handleMobilePublicCommandAck)
			r.Post("/mobile/public/inventory/scan", s.handleMobilePublicInventoryScan)
			r.Group(func(r chi.Router) {
				r.Use(s.withSession(false))
				r.Use(s.csrf)
				r.Post("/auth/logout", s.handleLogout)
				r.Post("/auth/mfa/setup", s.handleMFASetup)
				r.Get("/auth/mfa/qr.png", s.handleMFAQR)
				r.Post("/auth/mfa/verify", s.handleMFAVerify)
			})
			r.Group(func(r chi.Router) {
				r.Use(s.withSession(true))
				r.Use(s.csrf)
				r.Get("/me", s.handleMe)
				r.Post("/auth/password", s.handlePassword)
				r.Group(func(r chi.Router) {
					r.Use(s.passwordGate)
					r.Use(s.withTenantOverride)
					r.Get("/dashboard/overview", s.handleOverview)
					r.Get("/agents", s.handleAgents)
					r.Get("/agents/{id}", s.handleAgentDetail)
					r.Get("/agents/{id}/live-metrics", s.handleAgentLiveMetrics)
					r.Get("/agents/{id}/live-stream-hint", s.handleAgentLiveStreamHint)
					r.Get("/agents/{id}/inventory-changes", s.handleAgentInventoryChanges)
					r.Get("/host-users", s.handleHostUsers)
					r.Get("/agent-packages", s.handleAgentPackages)
					r.Get("/licenses", s.handleLicenseList)
					r.Get("/msi-packages", s.handleMSIPackages)
					r.Get("/msi-catalog", s.handleMSICatalog)
					r.Get("/settings/options", s.handlePanelOptionsGet)
					r.Get("/settings/smtp", s.handleServerSMTPGet)
					r.Get("/agent-packages/{name}", s.handleAgentPackageDownload)
					r.Get("/security-events", s.handleSecurityEvents)
					r.Get("/system-errors", s.handleSystemErrors)
					r.Get("/alerts", s.handleAlerts)
					r.Get("/backups/jobs", s.handleBackupJobs)
					r.Get("/backups/jobs/{id}/recovery-points", s.handleBackupRecoveryPoints)
					r.Get("/patches", s.handlePatches)
					r.Get("/updates/plans", s.handleUpdatePlans)
					r.Get("/agent-updates", s.handleAgentUpdates)
					r.Get("/agent-rollouts", s.handleRolloutList)
					r.Get("/restore/plans", s.handleRestorePlans)
					r.Get("/network/sites", s.handleNetworkSites)
					r.Get("/network/tree", s.handleNetworkTree)
					r.Get("/network/maps", s.handleNetworkMapsList)
					r.Get("/network/maps/{id}/workspace", s.handleNetworkMapWorkspace)
					r.Get("/network/maps/{id}", s.handleNetworkMapGet)
					r.Get("/msi-distribution-tasks", s.handleMSIDistributionTasks)
					r.Get("/network/devices", s.handleNetworkDevices)
					r.Get("/network/devices/duplicates", s.handleNetworkDeviceDuplicates)
					r.Get("/network/devices/{id}", s.handleNetworkDeviceGet)
					r.Get("/network/devices/{id}/checks", s.handleDeviceChecks)
					r.Get("/network/devices/{id}/status-history", s.handleDeviceStatusHistory)
					r.Get("/network/devices/{id}/snmp-interfaces", s.handleSnmpInterfaces)
					r.Get("/network/checks/{id}/results", s.handleCheckResults)
					r.Get("/network/discovery", s.handleNetworkDiscovery)
					r.Get("/network/sites/{id}/map", s.handleNetworkMap)
					r.Get("/network/sites/{id}/workspace", s.handleNetworkSiteWorkspace)
					r.Get("/network/alerts", s.handleNetworkAlerts)
					// ---------- Network deep (read) ----------
					r.Get("/network/traps", s.handleNetworkTraps)
					r.Get("/network/netflow", s.handleNetworkNetflow)
					r.Get("/network/mibs", s.handleNetworkMIBs)
					r.Get("/network/port-maps", s.handleNetworkPortMaps)
					r.Get("/network/port-maps/correlate", s.handleNetworkPortMapCorrelate)
					r.Get("/network/port-maps/traffic", s.handleNetworkPortMapTraffic)
					r.Get("/network/syslog", s.handleSyslogEvents)
					r.Get("/network/snmpv3-credentials", s.handleSNMPv3CredList)
					r.Get("/network/uptime-report", s.handleNetworkUptimeReport)
					// ---------- AD integration (read) ----------
					r.Get("/ad/connectors", s.handleADConnectorList)
					r.Get("/ad/users", s.handleADUsers)
					r.Get("/ad/groups", s.handleADGroups)
					r.Get("/ad/tree", s.handleADTree)
					r.Get("/ad/rsop", s.handleADRsopList)
					r.Get("/ad/local-policy/templates", s.handleLocalPolicyTemplateList)
					r.Get("/dataguard/acls", s.handleDataGuardACLList)
					r.Get("/dataguard/device-policy", s.handleDGDevicePolicyGet)
					r.Get("/dataguard/device-principals", s.handleDGDevicePrincipals)
					// ---------- Mobile devices (read) ----------
					r.Get("/mobile/devices", s.handleMobileDeviceList)
					r.Get("/mobile/devices/{id}", s.handleMobileDeviceGet)
					r.Get("/mobile/devices/{id}/commands", s.handleMobileDeviceCommandList)
					r.Get("/mobile/enrollment-tokens", s.handleMobileEnrollmentTokenList)
					r.Get("/updates/schedules", s.handleUpdateScheduleList)
					r.Get("/notifications/channels", s.handleNotificationChannels)
					r.Get("/clients", s.handleClientsList)
					r.Get("/clients/{id}/product-license", s.handleProductLicenseGet)
					r.Get("/clients/{id}/agent-installer", s.handleClientInstallerBundle)
					r.Get("/clients/{id}/agent-installer.zip", s.handleClientInstallerDownloadZIP)
					r.Get("/clients/{id}/agent-installer.msi", s.handleClientInstallerDownloadMSI)
					r.Get("/clients/{id}/scan-server-installer.msi", s.handleClientInstallerDownloadScanMSI)
					r.Get("/product-licenses", s.handleProductLicenseList)
					r.Get("/about", s.handleAbout)
					r.Get("/dataguard/policies", s.handleDataGuardPolicies)
					r.Get("/dataguard/usb-events", s.handleDataGuardUSBEvents)
					r.Get("/alert-rules", s.handleAlertRules)
					r.Get("/reports/schedules", s.handleReportSchedules)
					r.Get("/activity/summary", s.handleActivitySummary)
					r.Get("/activity/accounts", s.handleActivityAccountsList)
					r.Get("/activity/work-time", s.handleActivityWorkTime)
					r.Get("/activity/apps", s.handleActivityApps)
					r.Get("/activity/unclassified-apps", s.handleUnclassifiedApps)
					r.Get("/activity/unclassified-websites", s.handleUnclassifiedWebsites)
					r.Get("/activity/websites", s.handleActivityWebsites)
					r.Get("/activity/website-pages", s.handleActivityWebsitePages)
					r.Get("/activity/prints", s.handleActivityPrints)
					r.Get("/activity/bandwidth", s.handleActivityBandwidth)
					r.Get("/activity/screenshots", s.handleActivityScreenshots)
					r.Get("/activity/emails", s.handleActivityEmails)
					r.Get("/activity/blocks", s.handleActivityBlocks)
					r.Get("/activity/block-violations", s.handleActivityBlockViolations)
					r.Get("/activity/web-filter-lists", s.handleWebFilterLists)
					r.Get("/activity/productivity", s.handleProductivityCategories)
					r.Get("/activity/policy", s.handleActivityPolicyGet)
					r.Get("/dataguard/file-events", s.handleDataGuardFileEvents)
					// ---------- HelpDesk (read) ----------
					r.Get("/scripts", s.handleScriptLibraryList)
					r.Get("/scripts/runs", s.handleScriptRunHistory)
					r.Get("/assets/types", s.handleAssetTypesList)
					r.Get("/dataguard/usb-temp-unblocks", s.handleUSBTempUnblockList)
					r.Get("/deploy/deferred", s.handleDeployDeferredList)
					r.Get("/agents/{id}/im", s.handleAgentIMList)
					r.Get("/agents/{id}/commands", s.handleAgentCommandsList)
					r.Get("/agents/{id}/file-scan-results", s.handleAgentFileScanResults)
					r.Get("/agents/{id}/files/transfers", s.handleAgentFileTransfersList)
					r.Get("/agents/{id}/files/transfers/{xfer}", s.handleAgentFileTransferDownload)
					r.Get("/agents/{id}/exe-inventory", s.handleAgentExeInventory)
					r.Get("/agents/{id}/registry-inventory", s.handleAgentRegistryInventory)
					r.Get("/agents/{id}/winget-inventory", s.handleAgentWingetInventory)
					r.Get("/network/snmp-oid-profiles", s.handleSNMPOidProfilesList)
					r.Get("/network/counter-presets", s.handleNetworkCounterPresets)
					r.Get("/my-activity", s.handleMyActivity)
					r.Get("/remote/{id}/files", s.handleRemoteFilesList)
					r.Get("/remote/{id}/files/{xfer}", s.handleRemoteFileGet)
					r.Get("/reports/favorites", s.handleReportFavoritesList)
					r.Get("/reports/history", s.handleReportHistory)
					r.Get("/reports/spaces", s.handleReportSpacesList)
					r.Get("/network/map-tools", s.handleMapToolsList)
					r.Get("/inventory/mobile-scans", s.handleMobileInventoryScanList)
					r.Get("/inventory/mobile-scans/compare", s.handleMobileInventoryCompare)
					r.Get("/inventory/mobile-audits", s.handleMobileInventoryAuditsList)
					r.Get("/inventory/winget-upgrades", s.handleInventoryWingetUpgrades)
					r.Get("/helpdesk/tickets", s.handleHDTicketList)
					r.Get("/helpdesk/tickets/{id}", s.handleHDTicketGet)
					r.Get("/helpdesk/sla", s.handleHDSLAList)
					r.Get("/helpdesk/kb", s.handleHDKBList)
					r.Get("/helpdesk/kb/categories", s.handleHDKBCategoryList)
					r.Get("/helpdesk/kb/{id}", s.handleHDKBGet)
					r.Get("/helpdesk/approval-workflows", s.handleHDApprovalWorkflowList)
					r.Get("/helpdesk/broadcasts", s.handleHDBroadcastList)
					r.Get("/helpdesk/chat", s.handleHDChatList)
					r.Get("/helpdesk/chat/{id}/messages", s.handleHDChatMessages)
					r.Get("/helpdesk/categories", s.handleHDCategoryList)
					r.Get("/helpdesk/categories/{id}/staff", s.handleHDCategoryStaffList)
					r.Get("/helpdesk/kpi", s.handleHDKPI)
					r.Get("/helpdesk/tickets/{id}/attachments", s.handleHDTicketAttachmentList)
					r.Get("/helpdesk/tickets/{id}/attachments/{attID}", s.handleHDTicketAttachmentDownload)
					r.Get("/helpdesk/tickets/{id}/assets", s.handleHDTicketAssetsList)
					r.Get("/helpdesk/ticket-fields", s.handleHDTicketFieldsList)
					r.Get("/helpdesk/tickets/{id}/fields", s.handleHDTicketFieldValuesGet)
					r.Get("/helpdesk/tickets/{id}/approvals", s.handleHDTicketApprovalsList)
					r.Get("/helpdesk/tickets/{id}/watchers", s.handleHDTicketWatchersList)
					r.Get("/helpdesk/substitutions", s.handleHDSubstitutionsList)
					r.Get("/ad/users/cards", s.handleADUsersBusinessCards)
					r.Get("/assets/mine", s.handleMyAssets)
					r.Get("/whistleblower/policy", s.handleWhistleblowerPolicyGet)
					r.Get("/whistleblower/reports", s.handleWhistleblowerReportsList)
					r.Get("/whistleblower/reports/{id}", s.handleWhistleblowerReportGet)
					r.Group(func(r chi.Router) {
						r.Use(requireHelpdeskPortalWriter)
						r.Post("/helpdesk/tickets", s.handleHDTicketCreate)
						r.Patch("/helpdesk/tickets/{id}", s.handleHDTicketPatch)
						r.Post("/helpdesk/tickets/{id}/csat", s.handleHDTicketCSAT)
					})
					// ---------- Assets (read) ----------
					r.Get("/assets", s.handleAssetList)
					r.Get("/assets/export.csv", s.handleAssetsCSVExport)
					r.Get("/assets/software-patterns", s.handleSoftwarePatternList)
					r.Get("/assets/software-patterns/suggest", s.handleSoftwarePatternSuggest)
					r.Get("/assets/relation-graph", s.handleAssetRelationGraph)
					r.Get("/assets/{id}", s.handleAssetGet)
					r.Get("/assets/{id}/relations", s.handleAssetRelationsList)
					r.Get("/assets/{id}/attachments", s.handleAssetAttachmentList)
					r.Get("/assets/{id}/attachments/{attID}", s.handleAssetAttachmentDownload)
					r.Get("/assets/{id}/qr", s.handleAssetQR)
					r.Get("/assets/{id}/barcode.png", s.handleAssetBarcode)
					r.Get("/assets/{id}/barcode", s.handleAssetBarcode)
					r.Get("/assets/{id}/protocol.pdf", s.handleAssetProtocolPDF)
					r.Get("/agent-profiles", s.handleAgentProfilesList)
					r.Get("/agent-profiles/{id}", s.handleAgentProfileGet)
					r.Get("/users/smart-groups", s.handleSmartGroupsList)
					r.Get("/users/smart-groups/{id}/members", s.handleSmartGroupMembers)
					r.Get("/activity/identities", s.handleActivityIdentitiesList)
					r.Get("/compliance/notices", s.handleComplianceNoticesList)
					r.Get("/compliance/notices/{id}", s.handleComplianceNoticeGet)
					r.Get("/compliance/notices/{id}/pdf", s.handleCompliancePDF)
					// ---------- Inventory extended (read) ----------
					r.Get("/agents/{id}/startup-items", s.handleInventoryStartupItems)
					r.Get("/inventory/file-scan-policy", s.handleFileScanPolicyGet)
					r.Get("/inventory/offline-scans", s.handleOfflineScanList)
					// ---------- SmartTime / Users extended ----------
					r.Get("/activity/productivity-trend", s.handleProductivityTrend)
					r.Get("/helpdesk/mail/inboxes", s.handleHDMailInboxList)
					r.Group(func(r chi.Router) {
						r.Use(requireRole(auth.RoleOperator))
						// ---------- HelpDesk (write — operator+) ----------
						r.Post("/scripts", s.handleScriptLibraryCreate)
						r.Post("/scripts/run", s.handleScriptRun)
						r.Post("/assets/types", s.handleAssetTypeCreate)
						r.Post("/assets/types/{id}/attributes", s.handleAssetTypeAttrCreate)
						r.Patch("/assets/{id}/attributes", s.handleAssetPatchAttributes)
						r.Post("/dataguard/usb-temp-unblocks", s.handleUSBTempUnblockCreate)
						r.Post("/dataguard/usb-temp-unblocks/{id}/revoke", s.handleUSBTempUnblockRevoke)
						r.Post("/deploy/deferred/{id}/cancel", s.handleDeployDeferredCancel)
						r.Post("/agents/{id}/im", s.handleAgentIMSend)
						r.Post("/remote/{id}/block-input", s.handleRemoteBlockInput)
						r.Post("/remote/{id}/monitor", s.handleRemoteMonitor)
						r.Post("/remote/{id}/screen-mask", s.handleRemoteScreenMask)
						r.Post("/remote/{id}/files", s.handleRemoteFileUpload)
						r.Post("/remote/{id}/files/request", s.handleRemoteFileDownloadRequest)
						r.Post("/reports/favorites", s.handleReportFavoriteCreate)
						r.Delete("/reports/favorites/{id}", s.handleReportFavoriteDelete)
						r.Post("/reports/spaces", s.handleReportSpaceCreate)
						r.Post("/reports/ensure-defaults", s.handleReportEnsureDefaults)
						r.Delete("/reports/spaces/{id}", s.handleReportSpaceDelete)
						r.Post("/network/map-tools", s.handleMapToolCreate)
						r.Delete("/network/map-tools/{id}", s.handleMapToolDelete)
						r.Post("/inventory/mobile-scans", s.handleMobileInventoryScanCreate)
						r.Post("/inventory/mobile-audits", s.handleMobileInventoryAuditCreate)
						r.Post("/helpdesk/sla", s.handleHDSLACreate)
						r.Patch("/helpdesk/sla/{id}", s.handleHDSLAPatch)
						r.Post("/helpdesk/kb", s.handleHDKBCreate)
						r.Patch("/helpdesk/kb/{id}", s.handleHDKBPatch)
						r.Delete("/helpdesk/kb/{id}", s.handleHDKBDelete)
						r.Post("/helpdesk/kb/categories", s.handleHDKBCategoryCreate)
						r.Post("/helpdesk/approval-workflows", s.handleHDApprovalWorkflowCreate)
						r.Post("/helpdesk/tickets/{id}/approvals/apply-workflow", s.handleHDTicketApplyWorkflow)
						r.Post("/helpdesk/broadcasts", s.handleHDBroadcastCreate)
						r.Post("/helpdesk/broadcasts/{id}/ack", s.handleHDBroadcastAck)
						r.Post("/helpdesk/chat", s.handleHDChatCreate)
						r.Post("/helpdesk/chat/{id}/messages", s.handleHDChatPost)
						// ---------- Assets (write — operator+) ----------
						r.Post("/assets", s.handleAssetCreate)
						r.Post("/assets/import", s.handleAssetsCSVImport)
						r.Post("/assets/software-patterns", s.handleSoftwarePatternCreate)
						r.Patch("/assets/software-patterns/{id}", s.handleSoftwarePatternPatch)
						r.Delete("/assets/software-patterns/{id}", s.handleSoftwarePatternDelete)
						r.Post("/assets/{id}/attachments", s.handleAssetAttachmentUpload)
						r.Delete("/assets/{id}/attachments/{attID}", s.handleAssetAttachmentDelete)
						r.Post("/assets/duplicate-bulk", s.handleAssetDuplicateBulk)
						r.Post("/assets/{id}/duplicate", s.handleAssetDuplicate)
						r.Patch("/assets/{id}/owner", s.handleAssetPatchOwner)
						r.Post("/assets/{id}/relations", s.handleAssetRelationCreate)
						r.Delete("/assets/{id}/relations/{relID}", s.handleAssetRelationDelete)
						r.Post("/helpdesk/tickets/{id}/assets", s.handleHDTicketAssetLink)
						r.Delete("/helpdesk/tickets/{id}/assets/{assetID}", s.handleHDTicketAssetUnlink)
						r.Post("/helpdesk/ticket-fields", s.handleHDTicketFieldCreate)
						r.Post("/helpdesk/seed-defaults", s.handleHDSeedDefaults)
						r.Put("/helpdesk/tickets/{id}/fields", s.handleHDTicketFieldValuesPut)
						r.Post("/helpdesk/tickets/{id}/approvals", s.handleHDTicketApprovalRequest)
						r.Post("/helpdesk/tickets/{id}/approvals/{approvalID}/decide", s.handleHDTicketApprovalDecide)
						r.Post("/helpdesk/tickets/{id}/watchers", s.handleHDTicketWatcherAdd)
						r.Delete("/helpdesk/tickets/{id}/watchers/{userID}", s.handleHDTicketWatcherRemove)
						r.Post("/helpdesk/tickets/{id}/escalate", s.handleHDTicketEscalate)
						r.Post("/helpdesk/substitutions", s.handleHDSubstitutionCreate)
						r.Delete("/helpdesk/substitutions/{id}", s.handleHDSubstitutionDelete)
						r.Put("/whistleblower/policy", s.handleWhistleblowerPolicyPut)
						r.Patch("/whistleblower/reports/{id}", s.handleWhistleblowerReportPatch)
						// ---------- Inventory extended (write) ----------
						r.Put("/inventory/file-scan-policy", s.handleFileScanPolicyPut)
						r.Post("/inventory/offline-scans/import", s.handleOfflineScanImport)
						r.Get("/inventory/offline-scans/generate", s.handleOfflineScannerGenerate)
						// ---------- HelpDesk categories + attachments (write) ----------
						r.Post("/helpdesk/categories", s.handleHDCategoryCreate)
						r.Delete("/helpdesk/categories/{id}", s.handleHDCategoryDelete)
						r.Put("/helpdesk/categories/{id}/staff", s.handleHDCategoryStaffSet)
						r.Post("/helpdesk/categories/{id}/staff", s.handleHDCategoryStaffAdd)
						r.Delete("/helpdesk/categories/{id}/staff/{userID}", s.handleHDCategoryStaffRemove)
						r.Post("/helpdesk/tickets/{id}/attachments", s.handleHDTicketAttachmentUpload)
						r.Post("/helpdesk/mail/inboxes", s.handleHDMailInboxCreate)
						r.Patch("/helpdesk/mail/inboxes/{id}", s.handleHDMailInboxPatch)
						r.Post("/helpdesk/mail/ingest", s.handleHDMailIngest)
						r.Post("/helpdesk/mail/inboxes/{id}/delete", s.handleHDMailInboxDelete)
						// ---------- Network extras (write) ----------
						r.Post("/network/syslog/ingest", s.handleSyslogIngest)
						r.Post("/network/snmpv3-credentials", s.handleSNMPv3CredCreate)
						r.Delete("/network/snmpv3-credentials/{id}", s.handleSNMPv3CredDelete)
						// ---------- DataGuard device policy (write) ----------
						r.Put("/dataguard/device-policy", s.handleDGDevicePolicyPut)
						r.Put("/dataguard/device-principals", s.handleDGDevicePrincipalPut)
						r.Delete("/dataguard/device-principals/{id}", s.handleDGDevicePrincipalDelete)
					})
					r.Group(func(r chi.Router) {
						r.Use(requireRole(auth.RoleOperator))
						r.Post("/alerts/{id}/ack", s.handleAlertStatus("ack"))
						r.Post("/alerts/{id}/close", s.handleAlertStatus("closed"))
						r.Post("/updates/plans", s.handleUpdatePlanCreate)
						r.Post("/updates/plans/{id}/confirm", s.handleUpdatePlanAction("confirm"))
						r.Post("/updates/plans/{id}/cancel", s.handleUpdatePlanAction("cancel"))
						r.Post("/updates/plans/{id}/dispatch", s.handleUpdatePlanDispatch)
						r.Post("/updates/schedules", s.handleUpdateScheduleCreate)
						r.Patch("/updates/schedules/{id}", s.handleUpdateSchedulePatch)
						r.Delete("/updates/schedules/{id}", s.handleUpdateScheduleDelete)
						r.Post("/updates/scan-all", s.handleUpdatesScanAll)
						r.Post("/updates/install-missing", s.handleUpdatesInstallMissing)
						r.Post("/restore/plans", s.handleRestoreCreate)
						r.Post("/reports", s.handleReportCreate)
						r.Post("/reports/schedules", s.handleReportScheduleCreate)
						r.Delete("/reports/schedules/{id}", s.handleReportScheduleDelete)
						r.Post("/activity/collect", s.handleActivityCollect)
						r.Post("/network/traps", s.handleNetworkTrapIngest)
						r.Post("/network/netflow", s.handleNetworkNetflowIngest)
						r.Post("/network/mibs", s.handleNetworkMIBCreate)
						r.Put("/network/port-maps", s.handleNetworkPortMapUpsert)
						r.Post("/network/port-maps/correlate", s.handleNetworkPortMapCorrelate)
						r.Post("/mobile/devices", s.handleMobileDeviceRegister)
						r.Post("/mobile/devices/heartbeat", s.handleMobileDeviceHeartbeat)
						r.Post("/mobile/devices/{id}/commands", s.handleMobileDeviceCommandCreate)
						r.Patch("/mobile/devices/{id}", s.handleMobileDevicePatch)
						r.Delete("/mobile/devices/{id}", s.handleMobileDeviceDelete)
						r.Post("/network/maps", s.handleNetworkMapCreate)
						r.Post("/network/maps/ensure-smart-defaults", s.handleNetworkSmartMapsEnsure)
						r.Put("/network/maps/{id}", s.handleNetworkMapUpdate)
						r.Delete("/network/maps/{id}", s.handleNetworkMapDelete)
						r.Post("/network/devices", s.handleNetworkDeviceCreate)
						r.Patch("/network/devices/{id}", s.handleNetworkDevicePatch)
						r.Post("/network/devices/{id}/detect-services", s.handleDeviceDetectServices)
						r.Delete("/network/devices/{id}", s.handleNetworkDeviceDelete)
						r.Post("/agent-profiles", s.handleAgentProfileCreate)
						r.Put("/agent-profiles/{id}", s.handleAgentProfileUpdate)
						r.Delete("/agent-profiles/{id}", s.handleAgentProfileDelete)
						r.Post("/agent-profiles/{id}/bindings", s.handleAgentProfileBind)
						r.Delete("/agent-profiles/{id}/bindings/{bid}", s.handleAgentProfileUnbind)
						r.Post("/users/smart-groups", s.handleSmartGroupCreate)
						r.Put("/users/smart-groups/{id}", s.handleSmartGroupUpdate)
						r.Delete("/users/smart-groups/{id}", s.handleSmartGroupDelete)
						r.Post("/activity/users/merge", s.handleActivityUsersMerge)
						r.Post("/compliance/notices/{id}/ack", s.handleComplianceAck)
						r.Post("/network/devices/{id}/checks", s.handleDeviceCheckCreate)
						r.Patch("/network/checks/{id}", s.handleCheckPatch)
						r.Delete("/network/checks/{id}", s.handleCheckDelete)
						r.Post("/network/checks/{id}/run", s.handleCheckRun)
						r.Put("/network/sites/{id}/map", s.handleNetworkMapPut)
						r.Post("/network/alerts/{id}/ack", s.handleNetworkAlertAck)
						r.Post("/network/sites/{id}/probe", s.handleNetworkProbeRun)
						r.Post("/network/sites/{id}/detect-services", s.handleSiteDetectServices)
						r.Post("/agents/deploy-msi-bulk", s.handleAgentsDeployMSIBulk)
						r.Post("/msi-distribution-tasks/{batchID}/cancel-queued", s.handleMSIDistributionCancelQueued)
						r.Post("/msi-distribution-tasks/{batchID}/retry-failed", s.handleMSIDistributionRetryFailed)
						r.Post("/agents/{id}/inventory-refresh", s.handleAgentInventoryRefresh)
						r.Post("/agents/{id}/activity-collect", s.handleAgentActivityCollect)
						r.Post("/agents/{id}/deploy-msi", s.handleAgentDeployMSI)
						r.Post("/agents/{id}/catalog-deploy", s.handleAgentCatalogDeploy)
						r.Post("/agents/{id}/wu/scan", s.handleAgentWuScan)
						r.Post("/agents/{id}/wu/install", s.handleAgentWuInstall)
						r.Post("/agents/{id}/host-credentials", s.handleHostCredentialSet)
						r.Post("/agents/{id}/host-credentials/reveal", s.handleHostCredentialReveal)
						r.Post("/agents/{id}/remote/start", s.handleRemoteStart)
						r.Post("/agents/{id}/reboot", s.handleAgentPower("reboot_host"))
						r.Post("/agents/{id}/shutdown", s.handleAgentPower("shutdown_host"))
						r.Post("/agents/{id}/wake", s.handleAgentWakeOnLan)
						r.Post("/agents/{id}/file-scan", s.handleAgentFileScan)
						r.Post("/agents/{id}/winget-upgrade", s.handleAgentWingetUpgrade)
						r.Post("/agents/{id}/winget/collect", s.handleAgentWingetCollect)
						r.Post("/agents/{id}/processes", s.handleAgentProcessList)
						r.Post("/agents/{id}/processes/kill", s.handleAgentProcessKill)
						r.Post("/agents/{id}/files/list", s.handleAgentFileList)
						r.Post("/agents/{id}/files/get", s.handleAgentFileGet)
						r.Post("/agents/{id}/files/put", s.handleAgentFilePut)
						r.Post("/agents/{id}/services/control", s.handleAgentServiceControl)
						r.Post("/agents/{id}/registry/read", s.handleAgentRegistryRead)
						r.Post("/agents/{id}/registry/write", s.handleAgentRegistryWrite)
						r.Post("/agents/{id}/exe-registry/collect", s.handleAgentExeRegistryCollect)
						r.Post("/agents/{id}/file-distribute", s.handleAgentFileDistribute)
						r.Post("/network/snmp-oid-profiles/{id}/apply", s.handleSNMPOidProfileApply)
						r.Post("/network/snmp-packs/ensure", s.handleNetworkSNMPPackEnsure)
						r.Post("/network/devices/{id}/counters", s.handleDeviceCounterCreate)
						r.Post("/agents/{id}/uninstall-msi", s.handleAgentUninstallMSI)
						r.Post("/agents/{id}/rsop/collect", s.handleAgentRsopCollect)
						r.Post("/agents/{id}/local-policy/apply", s.handleAgentLocalPolicyApply)
						r.Post("/remote/{id}/stop", s.handleRemoteStop)
						r.Get("/remote/{id}", s.handleRemoteStatus)
						r.Get("/remote/{id}/frame", s.handleRemoteFrame)
						r.Post("/remote/{id}/input", s.handleRemoteInput)
						r.Get("/remote/{id}/ws", s.handleRemoteWS)
					})
					r.Group(func(r chi.Router) {
						r.Use(requireRole(auth.RoleAdmin))
						r.Get("/settings/ip-allowlist", s.handleAllowList)
						r.Put("/settings/options", s.handlePanelOptionsPut)
						r.Put("/settings/smtp", s.handleServerSMTPPut)
						r.Post("/settings/smtp/test", s.handleServerSMTPTest)
						r.Post("/enrollment-tokens", s.handleTokenCreate)
						r.Post("/enrollment-tokens/{id}/revoke", s.handleTokenRevoke)
						r.Delete("/enrollment-tokens/{id}", s.handleTokenDelete)
						r.Put("/clients/{id}/product-license", s.handleProductLicenseUpsert)
						r.Post("/clients/{id}/product-license/reveal", s.handleProductLicenseReveal)
						r.Post("/product-licenses", s.handleProductLicenseUpsert)
						r.Post("/agents/{id}/revoke", s.handleAgentRevoke)
						r.Delete("/agents/{id}", s.handleAgentDelete)
						r.Post("/agents/{id}/update", s.handleAgentSelfUpdate)
						r.Post("/agents/update-outdated", s.handleAgentsUpdateOutdated)
						r.Post("/agents/{id}/branch", s.handleAgentBranchAssign)
						r.Post("/agent-rollouts", s.handleRolloutCreate)
						r.Post("/agent-rollouts/{id}/start", s.handleRolloutAction("start"))
						r.Post("/agent-rollouts/{id}/rollback", s.handleRolloutAction("rollback"))
						r.Post("/agent-rollouts/{id}/evaluate", s.handleRolloutAction("evaluate"))
						r.Post("/network/sites", s.handleNetworkSiteCreate)
						r.Patch("/network/sites/{id}", s.handleNetworkSiteUpdate)
						r.Delete("/network/sites/{id}", s.handleNetworkSiteDelete)
						r.Patch("/backups/jobs/{id}", s.handleBackupJobRPO)
						r.Post("/licenses", s.handleLicenseCreate)
						r.Patch("/licenses/{id}", s.handleLicensePatch)
						r.Delete("/licenses/{id}", s.handleLicenseDelete)
						r.Post("/msi-packages/upload", s.handleMSIPackageUpload)
						r.Delete("/msi-packages/{name}", s.handleMSIPackageDelete)
						r.Post("/msi-catalog", s.handleMSICatalogCreate)
						r.Delete("/msi-catalog/{id}", s.handleMSICatalogDelete)
						r.Post("/notifications/channels", s.handleNotificationChannelCreate)
						r.Post("/notifications/channels/{id}/test", s.handleNotificationChannelTest)
						r.Delete("/notifications/channels/{id}", s.handleNotificationChannelDelete)
						r.Post("/dataguard/policies", s.handleDataGuardPolicyCreate)
						r.Patch("/dataguard/policies/{id}", s.handleDataGuardPolicyPatch)
						r.Delete("/dataguard/policies/{id}", s.handleDataGuardPolicyDelete)
						// ---------- AD connectors (admin write) ----------
						r.Post("/ad/connectors", s.handleADConnectorCreate)
						r.Delete("/ad/connectors/{id}", s.handleADConnectorDelete)
						r.Post("/ad/connectors/{id}/sync", s.handleADConnectorSync)
						r.Post("/ad/local-policy/templates", s.handleLocalPolicyTemplateCreate)
						r.Post("/mobile/enrollment-tokens", s.handleMobileEnrollmentTokenCreate)
						r.Post("/mobile/enrollment-tokens/{id}/revoke", s.handleMobileEnrollmentTokenRevoke)
						// ---------- DataGuard ACLs (admin write) ----------
						r.Post("/dataguard/acls", s.handleDataGuardACLCreate)
						r.Patch("/dataguard/acls/{id}", s.handleDataGuardACLPatch)
						r.Delete("/dataguard/acls/{id}", s.handleDataGuardACLDelete)
						r.Post("/alert-rules", s.handleAlertRuleCreate)
						r.Patch("/alert-rules/{id}", s.handleAlertRulePatch)
						r.Delete("/alert-rules/{id}", s.handleAlertRuleDelete)
						r.Put("/activity/policy", s.handleActivityPolicyPut)
						r.Put("/activity/branch-policy", s.handleActivityBranchPolicyPut)
						r.Post("/activity/blocks", s.handleActivityBlockCreate)
						r.Delete("/activity/blocks/{id}", s.handleActivityBlockDelete)
						r.Post("/activity/web-filter-lists", s.handleWebFilterListCreate)
						r.Put("/activity/web-filter-lists/{id}", s.handleWebFilterListUpdate)
						r.Delete("/activity/web-filter-lists/{id}", s.handleWebFilterListDelete)
						r.Post("/activity/web-filter-lists/{id}/fetch", s.handleWebFilterListFetch)
						r.Post("/activity/productivity/categories", s.handleProductivityCategoryCreate)
						r.Post("/activity/productivity/rules", s.handleProductivityRuleCreate)
						r.Delete("/activity/productivity/rules/{id}", s.handleProductivityRuleDelete)
						r.Get("/settings/nakivo", s.handleNakivoGet)
						r.Put("/settings/nakivo", s.handleNakivoPut)
						r.Post("/settings/nakivo/sync", s.handleNakivoSync)
						r.Put("/settings/agent-policy/{tenant}", s.handlePolicyPut)
						r.Post("/restore/plans/{id}/approve", s.handleRestoreDecision(true))
						r.Post("/restore/plans/{id}/reject", s.handleRestoreDecision(false))
						r.Post("/settings/ip-allowlist", s.handleAllowAdd)
						r.Delete("/settings/ip-allowlist/{id}", s.handleAllowDelete)
						r.Get("/users", s.handleUsers)
						r.Post("/users", s.handleUserCreate)
						r.Patch("/users/{id}", s.handleUserPatch)
						r.Post("/clients", s.handleClientCreate)
						r.Patch("/clients/{id}", s.handleClientPatch)
						r.Post("/branches", s.handleBranchCreate)
						r.Patch("/branches/{id}", s.handleBranchPatch)
						r.Post("/clients/users", s.handleClientUserCreate)
						r.Get("/audit", s.handleAuditList)
						r.Get("/audit/verify", s.handleAuditVerify)
						r.Get("/audit/export", s.handleAuditExport)
						r.Get("/system/info", s.handleSystemInfo)
					})
				})
			})
			r.NotFound(func(w http.ResponseWriter, r *http.Request) { writeErr(w, 404, "not_found", "Nie znaleziono.") })
		})
		r.Handle("/*", s.spa())
	})
	return r
}

// AgentHandler serves the agent API (/agent/v1, phase F2): agent-scope IP allowlist,
// mTLS terminated by Caddy on :9443 (legacy :8443; client cert fingerprint forwarded by the trusted proxy).
func (s *Server) AgentHandler() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Get("/healthz", s.handleHealth)
	r.Group(func(r chi.Router) {
		r.Use(s.AgentGuard.Middleware)
		s.Agents.Mount(r)
		r.NotFound(func(w http.ResponseWriter, r *http.Request) { writeErr(w, 404, "not_found", "Nie znaleziono.") })
	})
	return r
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	peer := ipallow.ClientIP(r, ipallow.NewMatcher(nil)) // direct peer only, never forwarded headers
	if !s.health.Contains(peer) || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.Store.DB.Ping(ctx); err != nil {
		writeJSON(w, 503, map[string]any{"status": "degraded", "db": "down"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "db": "ok", "version": s.Version})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if !s.Cfg.CookieInsecure {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimitAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Live remote desktop traffic is already gated by session cookie + CSRF + session id.
		path := r.URL.Path
		if strings.Contains(path, "/remote/") && (strings.HasSuffix(path, "/frame") || strings.HasSuffix(path, "/input") || strings.HasSuffix(path, "/ws")) {
			next.ServeHTTP(w, r)
			return
		}
		ip := ipallow.FromContext(r.Context())
		if !s.apiRL.Allow(ip.String()) {
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "rate_limited", "Zbyt wiele żądań. Spróbuj za chwilę.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- helpers ----------

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg}})
}

func (s *Server) internalErr(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("internal error", "path", r.URL.Path, "err", err)
	writeErr(w, 500, "internal", "Błąd wewnętrzny serwera.")
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "Zbyt duże żądanie.")
			return false
		}
		writeErr(w, 400, "bad_request", "Nieprawidłowe dane wejściowe.")
		return false
	}
	if dec.More() {
		writeErr(w, 400, "bad_request", "Nieprawidłowe dane wejściowe.")
		return false
	}
	_, _ = io.Copy(io.Discard, r.Body)
	return true
}

func (s *Server) recoveryHash(userID, code string) []byte {
	m := hmac.New(sha256.New, s.Cfg.MasterKey)
	m.Write([]byte("arnet-recovery-v1|" + userID + "|" + auth.NormalizeRecoveryCode(code)))
	return m.Sum(nil)
}

func clientIP(r *http.Request) string {
	ip := ipallow.FromContext(r.Context())
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

func (s *Server) audit(r *http.Request, actorID, action, objType, objID, result string, details map[string]any) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Audit.Record(ctx, audit.Entry{ActorType: "user", ActorID: actorID, IP: clientIP(r), Action: action,
		ObjectType: objType, ObjectID: objID, Result: result, Details: details}); err != nil {
		slog.Error("audit write failed", "action", action, "err", err)
	}
}

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// SetCommandSigner enables ECDSA signing of queued agent commands.
func (s *Server) SetCommandSigner(signer *cmdsign.Signer) {
	s.CmdSigner = signer
	if s.Agents != nil {
		s.Agents.CmdSigner = signer
	}
}

// SetCA enables agent enrollment/renewal with the given CA.
func (s *Server) SetCA(ca *pki.CA) {
	s.CA = ca
	s.Agents.CA = ca
}
