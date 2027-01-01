package bitwardenimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
)

type importJSONShape struct {
	members  map[string]*importJSONShape
	elements *importJSONShape
}

func importJSONObject(members map[string]*importJSONShape) *importJSONShape {
	folded := make(map[string]*importJSONShape, len(members))
	for name, shape := range members {
		folded[foldMemberName(name)] = shape
	}
	return &importJSONShape{members: folded}
}

// Only members consumed by the typed import decoder are checked. Unknown
// members and their objects retain the existing forward-compatible handling.
var importItemJSONShape = importJSONObject(map[string]*importJSONShape{
	"type": nil, "name": nil, "notes": nil, "favorite": nil,
	"login": importJSONObject(map[string]*importJSONShape{
		"username": nil, "password": nil, "totp": nil, "fido2Credentials": nil,
		"uris": {elements: importJSONObject(map[string]*importJSONShape{"uri": nil})},
	}),
	"fields": {elements: importJSONObject(map[string]*importJSONShape{
		"name": nil, "value": nil, "type": nil,
	})},
})

// rejectDuplicateMembers examines the original, already syntax-validated JSON.
// Keep this import-only: ordinary JSON decoding can discard an earlier member
// before the complete-batch conversion has a chance to validate or preserve it.
func rejectDuplicateMembers(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	shape := &importJSONShape{elements: importItemJSONShape}
	if bytes.TrimSpace(data)[0] == '{' {
		shape = importJSONObject(map[string]*importJSONShape{"items": shape})
	}
	return uniqueJSONValue(decoder, shape)
}

func uniqueJSONValue(decoder *json.Decoder, shape *importJSONShape) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for decoder.More() {
		var child *importJSONShape
		if delimiter == '{' {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			// Object member tokens are strings in valid JSON. Match the same
			// Unicode case equivalence as encoding/json's struct decoding.
			if shape != nil {
				name := foldMemberName(token.(string))
				if member, known := shape.members[name]; known {
					if seen[name] {
						return errors.New("duplicate JSON member")
					}
					seen[name], child = true, member
				}
			}
		} else if shape != nil {
			child = shape.elements
		}
		if err := uniqueJSONValue(decoder, child); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

func foldMemberName(name string) string {
	return strings.Map(func(character rune) rune {
		minimum := character
		for folded := unicode.SimpleFold(character); folded != character; folded = unicode.SimpleFold(folded) {
			if folded < minimum {
				minimum = folded
			}
		}
		return minimum
	}, name)
}
