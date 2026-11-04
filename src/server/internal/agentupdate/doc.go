// Package agentupdate will implement agent OTA (phases F2/F5): agent_releases, Ed25519
// manifest verification (release key kept offline/HSM — the panel only verifies),
// rollout plans canary → staged → full, min_agent_version per tenant, rollback n-1.
// Not implemented in this release.
package agentupdate
