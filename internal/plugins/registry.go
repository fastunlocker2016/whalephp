package plugins

import (
	"crypto/ed25519"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// PluginStatus pairs a registered plugin manifest with its runtime enabled state.
type PluginStatus struct {
	Manifest PluginManifest `json:"manifest"`
	Enabled  bool           `json:"enabled"`
}

type pluginEntry struct {
	manifest PluginManifest
	caps     map[Capability]struct{}
	enabled  bool
}

// Registry enforces deny-by-default capability gating and Ed25519 trust verification.
type Registry struct {
	mu          sync.RWMutex
	trustedKeys map[string]ed25519.PublicKey
	entries     map[string]*pluginEntry
}

// NewRegistry creates a capability-gated plugin registry preloaded with all six
// built-in core WALLPHP plugins and a defensive copy of trustedKeys.
func NewRegistry(trustedKeys map[string]ed25519.PublicKey) *Registry {
	keysCopy := make(map[string]ed25519.PublicKey, len(trustedKeys))
	for kid, pub := range trustedKeys {
		if strings.TrimSpace(kid) == "" || len(pub) != ed25519.PublicKeySize {
			continue
		}
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, pub)
		keysCopy[kid] = cp
	}

	r := &Registry{
		trustedKeys: keysCopy,
		entries:     make(map[string]*pluginEntry),
	}

	for _, builtin := range BuiltInPlugins() {
		capSet := make(map[Capability]struct{}, len(builtin.Capabilities))
		for _, c := range builtin.Capabilities {
			capSet[c] = struct{}{}
		}
		r.entries[builtin.ID] = &pluginEntry{
			manifest: cloneManifest(builtin),
			caps:     capSet,
			enabled:  true,
		}
	}

	return r
}

// BuiltInPlugins returns copies of the six built-in core plugin manifests.
func (r *Registry) BuiltInPlugins() []PluginManifest {
	return BuiltInPlugins()
}

// Register verifies and registers an external/third-party plugin manifest.
// Unsigned, tampered, duplicate, unknown-capability, or unknown-key manifests are rejected fail-closed.
func (r *Registry) Register(manifest PluginManifest) error {
	if err := validateManifestMetadata(manifest); err != nil {
		return err
	}
	if strings.HasPrefix(manifest.ID, "core.") || manifest.TrustLevel == TrustBuiltIn {
		return fmt.Errorf("%w: external manifest cannot claim built-in identity or trust level", ErrInvalidManifest)
	}
	if strings.TrimSpace(manifest.KeyID) == "" {
		return fmt.Errorf("%w: signing key_id is required", ErrInvalidSignature)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.entries[manifest.ID]; exists {
		return fmt.Errorf("%w: %q", ErrPluginExists, manifest.ID)
	}

	pub, ok := r.trustedKeys[manifest.KeyID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUntrustedKey, manifest.KeyID)
	}

	if err := VerifyManifest(manifest, pub); err != nil {
		return err
	}

	stored := cloneManifest(manifest)
	stored.TrustLevel = TrustVerified
	capSet := make(map[Capability]struct{}, len(stored.Capabilities))
	for _, c := range stored.Capabilities {
		capSet[c] = struct{}{}
	}

	r.entries[stored.ID] = &pluginEntry{
		manifest: stored,
		caps:     capSet,
		enabled:  true,
	}
	return nil
}

// Authorize enforces deny-by-default capability gating for pluginID and cap.
func (r *Registry) Authorize(pluginID string, cap Capability) error {
	if !IsValidCapability(cap) {
		return fmt.Errorf("%w: %q", ErrUnknownCapability, cap)
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	entry, ok := r.entries[pluginID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrPluginNotFound, pluginID)
	}
	if !entry.enabled {
		return fmt.Errorf("%w: %q", ErrPluginDisabled, pluginID)
	}
	if entry.manifest.TrustLevel != TrustBuiltIn && entry.manifest.TrustLevel != TrustVerified {
		return fmt.Errorf("%w: plugin %q is not trusted", ErrCapabilityDenied, pluginID)
	}
	if _, allowed := entry.caps[cap]; !allowed {
		return fmt.Errorf("%w: plugin %q lacks capability %q", ErrCapabilityDenied, pluginID, cap)
	}
	return nil
}

// Enable marks a registered plugin as enabled.
func (r *Registry) Enable(pluginID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	entry, ok := r.entries[pluginID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrPluginNotFound, pluginID)
	}
	entry.enabled = true
	return nil
}

// Disable marks a registered plugin as disabled so subsequent Authorize calls fail closed.
func (r *Registry) Disable(pluginID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	entry, ok := r.entries[pluginID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrPluginNotFound, pluginID)
	}
	entry.enabled = false
	return nil
}

// List returns deterministic, sorted snapshots of all registered plugins.
func (r *Registry) List() []PluginStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ids := make([]string, 0, len(r.entries))
	for id := range r.entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	out := make([]PluginStatus, 0, len(ids))
	for _, id := range ids {
		entry := r.entries[id]
		out = append(out, PluginStatus{
			Manifest: cloneManifest(entry.manifest),
			Enabled:  entry.enabled,
		})
	}
	return out
}

// Get returns a defensive copy of a single registered plugin's status.
func (r *Registry) Get(pluginID string) (PluginStatus, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	entry, ok := r.entries[pluginID]
	if !ok {
		return PluginStatus{}, false
	}
	return PluginStatus{
		Manifest: cloneManifest(entry.manifest),
		Enabled:  entry.enabled,
	}, true
}
