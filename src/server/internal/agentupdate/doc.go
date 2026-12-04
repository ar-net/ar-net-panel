// Package agentupdate implements agent OTA rollouts (canary → staged → full),
// fail-threshold pause, and rollback to the previous published package (n-1).
// Package authenticity is verified by agents using the publisher ECDSA signature
// (ZIP.sig); command envelopes are signed separately via cmdsign.
package agentupdate
