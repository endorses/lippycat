package destinationaccess

import "errors"

// Intent is local operator configuration, not persisted access state or proof of
// authentication. Explicit distinguishes a selected setting from its default;
// an omitted enabled default never authorizes clearing a saved block.
type Intent struct {
	Mode     Mode
	Explicit bool
}

func (i Intent) Validate() error {
	if i.Mode == "" && !i.Explicit {
		return nil
	}
	if i.Mode != Enabled && i.Mode != Blocked {
		return errors.New("destination access must be enabled or blocked")
	}
	if i.Mode == Blocked && !i.Explicit {
		return errors.New("blocked destination access requires explicit local intent")
	}
	return nil
}

func (i Intent) EffectiveMode() Mode {
	if i.Mode == "" {
		return Enabled
	}
	return i.Mode
}
