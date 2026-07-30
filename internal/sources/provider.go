// Package sources defines the vulnerability data source Provider interface
// and a registry of the providers built into the bot.
package sources

import (
	"context"

	"github.com/alexereshkin/cvegochibot/internal/models"
)

// Provider fetches vulnerability records from a single upstream database.
//
// Fetch is given the opaque state it last returned (nil on first call) and
// returns newly observed vulnerabilities along with updated state to persist
// for the next call. A provider that has no notion of incremental fetching
// may ignore state and simply return every record it currently knows about;
// deduplication against previously delivered records is handled by the
// caller.
type Provider interface {
	Name() string
	Fetch(ctx context.Context, state []byte) ([]models.Vulnerability, []byte, error)
}

// Registry holds the set of providers known to the bot, keyed by name.
type Registry struct {
	providers map[string]Provider
	order     []string
}

// NewRegistry builds a Registry from the given providers.
func NewRegistry(providers ...Provider) *Registry {
	r := &Registry{providers: make(map[string]Provider, len(providers))}
	for _, p := range providers {
		if _, exists := r.providers[p.Name()]; exists {
			continue
		}
		r.providers[p.Name()] = p
		r.order = append(r.order, p.Name())
	}
	return r
}

// Get returns the provider registered under name, if any.
func (r *Registry) Get(name string) (Provider, bool) {
	p, ok := r.providers[name]
	return p, ok
}

// Names returns the registered provider names in registration order.
func (r *Registry) Names() []string {
	names := make([]string, len(r.order))
	copy(names, r.order)
	return names
}

// All returns the registered providers in registration order.
func (r *Registry) All() []Provider {
	out := make([]Provider, 0, len(r.order))
	for _, name := range r.order {
		out = append(out, r.providers[name])
	}
	return out
}
