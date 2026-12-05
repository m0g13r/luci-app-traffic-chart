package traffic

import (
	"log"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var (
	configDigitsRE  = regexp.MustCompile(`^[0-9]+$`)
	configDecimalRE = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?$`)
	configGroupRE   = regexp.MustCompile(`^category-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
	configIfaceRE   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// validConfigValue mirrors tc_cfg_valid() from trafficchart-common. Keep this
// deliberately narrow: configuration errors should fall back to the same
// defaults as the original shell implementation, not be partially accepted.
func validConfigValue(value, kind string) bool {
	switch kind {
	case "int":
		return configDigitsRE.MatchString(value)
	case "pint":
		return configDigitsRE.MatchString(value) && strings.Trim(value, "0") != ""
	case "ratio", "num":
		if !configDecimalRE.MatchString(value) {
			return false
		}
		n, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return false
		}
		if kind == "ratio" {
			return n > 0 && n < 1
		}
		return n >= 0 && n <= 1
	case "list":
		// tc_cfg_valid: `for t in $3` splits with the default shell IFS only.
		for _, token := range shellFields(value) {
			if !configDigitsRE.MatchString(token) {
				return false
			}
		}
		return true
	case "groups":
		for _, token := range shellFields(value) {
			if token != "none" && !configGroupRE.MatchString(token) {
				return false
			}
		}
		return true
	case "l2":
		return value == "auto" || (len(value) >= 1 && len(value) <= 2 && configDigitsRE.MatchString(value))
	case "text":
		return true
	case "iface":
		return len(value) <= 15 && configIfaceRE.MatchString(value)
	default:
		return false
	}
}

func normalizeConfigValue(value, kind string) string {
	switch kind {
	case "int", "pint":
		canonical := strings.TrimLeft(value, "0")
		if canonical == "" {
			return "0"
		}
		return canonical
	case "groups":
		// tc_cfg: `case " $val " in *" none "*) val="" ;; esac` matches only a
		// "none" token delimited by plain spaces, not by tab or newline.
		if strings.Contains(" "+value+" ", " none ") {
			return ""
		}
	}
	return value
}

// typedSetting has the same precedence as tc_cfg(): an explicitly-present
// environment value wins, even when invalid (callers retain the historical
// override behavior). Invalid UCI values are rejected as a whole and use the
// supplied default. Integer values are normalized to base ten so values such
// as "08" remain decimal in downstream arithmetic.
func typedSetting(envName, uciName, fallback, kind string, envLookup func(string) (string, bool), uci map[string]string) string {
	if raw, ok := envLookup(envName); ok {
		if validConfigValue(raw, kind) {
			return normalizeConfigValue(raw, kind)
		}
		// tc_cfg normalizes an explicit groups override without validating it.
		if kind == "groups" {
			return normalizeConfigValue(raw, kind)
		}
		return raw
	}
	if raw, ok := uci[uciName]; ok {
		if validConfigValue(raw, kind) {
			return normalizeConfigValue(raw, kind)
		}
		log.Printf("trafficchart: config: invalid value %q for option %s - using default %q", raw, uciName, fallback)
	}
	return fallback
}

func osEnvLookup(name string) (string, bool) {
	return os.LookupEnv(name)
}
