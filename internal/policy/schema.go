package policy

import (
	"fmt"
	"regexp"
	"sort"
)

// validateSchema implements a deliberately small JSON-Schema subset:
// type, properties, required, additionalProperties (bool), enum, pattern,
// maxLength, minimum, maximum and items. It is enough to pin down tool
// arguments without pulling in a full schema library.
func validateSchema(schema map[string]any, v any, at string) error {
	if t, ok := schema["type"].(string); ok {
		if !typeMatches(t, v) {
			return fmt.Errorf("%s: expected %s", at, t)
		}
	}
	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(v) {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s: value not in enum", at)
		}
	}
	if s, ok := v.(string); ok {
		if ml, ok := toFloat(schema["maxLength"]); ok && float64(len(s)) > ml {
			return fmt.Errorf("%s: longer than maxLength", at)
		}
		if pat, ok := schema["pattern"].(string); ok {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("%s: bad pattern in schema", at)
			}
			if !re.MatchString(s) {
				return fmt.Errorf("%s: does not match pattern", at)
			}
		}
	}
	if n, ok := toFloat(v); ok {
		if mn, ok := toFloat(schema["minimum"]); ok && n < mn {
			return fmt.Errorf("%s: below minimum", at)
		}
		if mx, ok := toFloat(schema["maximum"]); ok && n > mx {
			return fmt.Errorf("%s: above maximum", at)
		}
	}
	if obj, ok := v.(map[string]any); ok {
		props, _ := schema["properties"].(map[string]any)
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if _, ok := obj[fmt.Sprint(r)]; !ok {
					return fmt.Errorf("%s.%v: required", at, r)
				}
			}
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sub, known := props[k].(map[string]any)
			if !known {
				if ap, ok := schema["additionalProperties"].(bool); ok && !ap {
					return fmt.Errorf("%s.%s: unexpected property", at, k)
				}
				continue
			}
			if err := validateSchema(sub, obj[k], at+"."+k); err != nil {
				return err
			}
		}
	}
	if arr, ok := v.([]any); ok {
		if items, ok := schema["items"].(map[string]any); ok {
			for i, it := range arr {
				if err := validateSchema(items, it, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func typeMatches(t string, v any) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "number":
		_, ok := toFloat(v)
		return ok
	case "integer":
		f, ok := toFloat(v)
		return ok && f == float64(int64(f))
	case "null":
		return v == nil
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}
