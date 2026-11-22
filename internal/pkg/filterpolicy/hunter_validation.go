package filterpolicy

import (
	"errors"
	"strings"
)

// NormalizeHunter resolves the shared policy defaults and checks the existing
// hunter role restrictions without loading trust material or opening state.
// Resourceful verification and cached-policy activation remain owner operations.
func NormalizeHunter(c Config) (Config, error) {
	// Replicas are forbidden on hunters regardless of endpoint syntax. Do not
	// send these values through endpoint errors, which may echo credentials.
	// Keep Normalize's other profile errors and processor-mode checks intact.
	hasReplicas := strings.ToLower(strings.TrimSpace(c.Mode)) == "shared" && len(c.Replicas) > 0
	if hasReplicas {
		c.Replicas = nil
	}
	c, err := Normalize(c)
	if err != nil {
		return Config{}, err
	}
	if c.Mode != "shared" {
		return c, nil
	}
	if c.SigningKeyFile != "" || hasReplicas {
		return Config{}, errors.New("hunters cannot sign or replicate authority policy")
	}
	if c.Owner == "li" && c.Startup != "wait" {
		return Config{}, errors.New("LI-owned capture requires startup wait for a fresh signed revision")
	}
	return c, nil
}
