package api

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const GeneratedSecretPlaceholderPrefix = "SANDBOX_SECRET_"

const generatedSecretPlaceholderExample = GeneratedSecretPlaceholderPrefix + "<hex>"

// ParseSecret parses a secret string in the format "NAME=VALUE@host1,host2" or "NAME@host1,host2".
// When no inline value is provided, the value is read from the environment variable $NAME.
func ParseSecret(s string) (string, Secret, error) {
	atIdx := strings.LastIndex(s, "@")
	if atIdx == -1 {
		return "", Secret{}, fmt.Errorf("missing @hosts (format: NAME=VALUE@host1,host2 or NAME@host1,host2)")
	}

	hostsStr := s[atIdx+1:]
	hosts, err := parseSecretHosts(hostsStr)
	if err != nil {
		return "", Secret{}, err
	}

	nameValue := s[:atIdx]
	eqIdx := strings.Index(nameValue, "=")

	var name, value string
	if eqIdx == -1 {
		name = nameValue
		value = os.Getenv(name)
		if value == "" {
			return "", Secret{}, fmt.Errorf("environment variable $%s is not set (hint: use 'sudo -E' to preserve env vars, or pass inline: %s=VALUE@%s)", name, name, hostsStr)
		}
	} else {
		name = nameValue[:eqIdx]
		value = nameValue[eqIdx+1:]
	}

	if name == "" {
		return "", Secret{}, fmt.Errorf("secret name cannot be empty")
	}

	return name, Secret{
		Value: value,
		Hosts: hosts,
	}, nil
}

// ParseSecretFile parses a secret string in the format "NAME=/path/to/file@host1,host2".
// The file is read at request time rather than at start, so a value that rotates
// during the VM's lifetime stays current. The file must exist and be non-empty
// when the sandbox starts — a typo in the path should fail loudly here and not
// silently produce requests with an empty credential.
func ParseSecretFile(s string) (string, Secret, error) {
	atIdx := strings.LastIndex(s, "@")
	if atIdx == -1 {
		return "", Secret{}, fmt.Errorf("missing @hosts (format: NAME=/path/to/file@host1,host2)")
	}

	hosts, err := parseSecretHosts(s[atIdx+1:])
	if err != nil {
		return "", Secret{}, err
	}

	nameValue := s[:atIdx]
	eqIdx := strings.Index(nameValue, "=")
	if eqIdx == -1 {
		return "", Secret{}, fmt.Errorf("missing =path (format: NAME=/path/to/file@host1,host2)")
	}

	name := strings.TrimSpace(nameValue[:eqIdx])
	path := strings.TrimSpace(nameValue[eqIdx+1:])
	if name == "" {
		return "", Secret{}, fmt.Errorf("secret name cannot be empty")
	}
	if path == "" {
		return "", Secret{}, fmt.Errorf("secret file path cannot be empty")
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", Secret{}, fmt.Errorf("resolve %q: %w", path, err)
	}

	content, err := os.ReadFile(abs)
	if err != nil {
		return "", Secret{}, fmt.Errorf("read %q: %w", abs, err)
	}
	if len(strings.TrimSpace(string(content))) == 0 {
		return "", Secret{}, fmt.Errorf("secret file %q is empty", abs)
	}

	return name, Secret{ValueFile: abs, Hosts: hosts}, nil
}

// ParseSecretPlaceholder parses a placeholder override in the format
// "NAME=PLACEHOLDER".
func ParseSecretPlaceholder(s string) (string, string, error) {
	eqIdx := strings.Index(s, "=")
	if eqIdx == -1 {
		return "", "", fmt.Errorf("missing = (format: NAME=PLACEHOLDER)")
	}

	name := strings.TrimSpace(s[:eqIdx])
	if name == "" {
		return "", "", fmt.Errorf("secret name cannot be empty")
	}

	placeholder := strings.TrimSpace(s[eqIdx+1:])
	if placeholder == "" {
		return "", "", fmt.Errorf("secret placeholder cannot be empty")
	}

	return name, placeholder, nil
}

// ParseSecretBodyTarget parses a body-replacement target in the format
// "NAME=METHOD PATH-REGEX" (e.g. "GUESTOO_PW=POST /auth/"). It returns the
// secret name and the "METHOD PATH-REGEX" target to append to that secret's
// ReplaceInBody list; the target itself is validated with ParseBodyTarget by
// the caller / config validation.
func ParseSecretBodyTarget(s string) (string, string, error) {
	eqIdx := strings.Index(s, "=")
	if eqIdx == -1 {
		return "", "", fmt.Errorf("missing = (format: NAME=METHOD PATH-REGEX)")
	}

	name := strings.TrimSpace(s[:eqIdx])
	if name == "" {
		return "", "", fmt.Errorf("secret name cannot be empty")
	}

	target := strings.TrimSpace(s[eqIdx+1:])
	if target == "" {
		return "", "", fmt.Errorf("body target cannot be empty (format: NAME=METHOD PATH-REGEX)")
	}

	return name, target, nil
}

type namedSecretPlaceholder struct {
	name  string
	value string
}

// ValidateSecretPlaceholders rejects placeholder pairs that can make
// substitution order-dependent at request time.
func ValidateSecretPlaceholders(secrets map[string]Secret) error {
	placeholders := make([]namedSecretPlaceholder, 0, len(secrets))
	generatedNames := make([]string, 0, len(secrets))
	for name, secret := range secrets {
		if secret.Placeholder == "" {
			generatedNames = append(generatedNames, name)
			continue
		}
		placeholders = append(placeholders, namedSecretPlaceholder{
			name:  name,
			value: secret.Placeholder,
		})
	}

	sort.Slice(placeholders, func(i, j int) bool {
		if placeholders[i].value == placeholders[j].value {
			return placeholders[i].name < placeholders[j].name
		}
		return placeholders[i].value < placeholders[j].value
	})
	sort.Strings(generatedNames)

	for i := 0; i < len(placeholders); i++ {
		for j := i + 1; j < len(placeholders); j++ {
			left := placeholders[i]
			right := placeholders[j]
			if !secretPlaceholdersOverlap(left.value, right.value) {
				continue
			}
			return fmt.Errorf(
				"secret placeholders %q (%s) and %q (%s) overlap",
				left.name,
				left.value,
				right.name,
				right.value,
			)
		}
	}

	if len(generatedNames) == 0 {
		return nil
	}

	for _, placeholder := range placeholders {
		if !strings.Contains(GeneratedSecretPlaceholderPrefix, placeholder.value) {
			continue
		}
		return fmt.Errorf(
			"secret placeholders %q (%s) and %q (%s) overlap",
			placeholder.name,
			placeholder.value,
			generatedNames[0],
			generatedSecretPlaceholderExample,
		)
	}

	return nil
}

func secretPlaceholdersOverlap(left, right string) bool {
	return strings.Contains(left, right) || strings.Contains(right, left)
}

func parseSecretHosts(hostsStr string) ([]string, error) {
	if hostsStr == "" {
		return nil, fmt.Errorf("no hosts specified after @")
	}

	rawHosts := strings.Split(hostsStr, ",")
	hosts := make([]string, 0, len(rawHosts))
	for _, host := range rawHosts {
		host = strings.TrimSpace(host)
		if host == "" {
			return nil, fmt.Errorf("secret host cannot be empty")
		}
		hosts = append(hosts, host)
	}

	if len(hosts) == 0 {
		return nil, fmt.Errorf("no hosts specified after @")
	}

	return hosts, nil
}
