package cmdutil

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// ResolveEventDestination reads the immediate receiver's immutable logical
// identity and pinned certificate with the same precedence as other settings.
// Omitting both settings retains an explicitly unbound compatibility profile;
// callers enforce whether their delivery profile permits that omission.
func ResolveEventDestination(v *viper.Viper, flags *pflag.FlagSet, namespace string) (eventdest.Binding, error) {
	id, cert, err := eventDestinationSettings(v, flags, namespace)
	if err != nil {
		return eventdest.Binding{}, err
	}
	if id == "" && cert == "" {
		return eventdest.Binding{}, nil
	}
	return eventdest.LoadBinding(id, cert)
}

// ResolveEventIngressDestination selects the logical identity served locally.
func ResolveEventIngressDestination(v *viper.Viper, flags *pflag.FlagSet, namespace string) (string, error) {
	key := namespace + ".events.ingress.destination_id"
	id, err := (StringSetting{Key: key, Flag: "event-ingress-destination-id", Environment: "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))}).Resolve(v, flags)
	if err != nil {
		return "", err
	}
	if id != "" {
		if err := eventdest.ValidateDestination(id); err != nil {
			return "", fmt.Errorf("%s: %w", key, err)
		}
	}
	return id, nil
}

// EventDestinationConfigured reports whether the selected settings request a
// receiver binding. It validates the pair without opening the certificate.
func EventDestinationConfigured(v *viper.Viper, flags *pflag.FlagSet, namespace string) (bool, error) {
	id, _, err := eventDestinationSettings(v, flags, namespace)
	return id != "", err
}

func eventDestinationSettings(v *viper.Viper, flags *pflag.FlagSet, namespace string) (string, string, error) {
	resolve := func(leaf, flag string) (string, error) {
		key := namespace + ".events." + leaf
		setting := StringSetting{Key: key, Flag: flag, Environment: "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))}
		if namespace == "hunter" {
			setting.EnvironmentPrefix = "LIPPYCAT"
		}
		return setting.Resolve(v, flags)
	}
	id, err := resolve("destination_id", "event-destination-id")
	if err != nil {
		return "", "", err
	}
	cert, err := resolve("trusted_cert", "event-trusted-cert")
	if err != nil {
		return "", "", err
	}
	if (id == "") != (cert == "") {
		return "", "", fmt.Errorf("%s.events.destination_id and trusted_cert must be configured together", namespace)
	}
	return id, cert, nil
}
