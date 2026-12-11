package conformance

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The machine-readable parts of the specification (../spec), so the tests check shapes
// against the same definitions as the prose.

var (
	schemas = map[string]*jsonschema.Schema{} // by file name, e.g. "jwks.schema.json"
	openapi = map[string]OpenAPI{}            // by name, e.g. "survey-host"
)

// A path item holds operations by method, next to fields such as description.
type OpenAPI struct {
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

type Operation struct {
	Responses map[string]any `json:"responses"`
}

func loadSpec() error {
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()

	files, err := filepath.Glob(filepath.Join(config.SpecDir, "schemas", "*.json"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no JSON Schemas in %s/schemas: set SPEC_DIR", config.SpecDir)
	}
	ids := map[string]string{}
	for _, file := range files {
		data, err := os.Open(file)
		if err != nil {
			return err
		}
		document, err := jsonschema.UnmarshalJSON(data)
		data.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		id := document.(map[string]any)["$id"].(string)
		if err := compiler.AddResource(id, document); err != nil {
			return err
		}
		ids[filepath.Base(file)] = id
	}
	for name, id := range ids {
		if schemas[name], err = compiler.Compile(id); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}

	for _, name := range []string{"identity-provider", "survey-host", "next"} {
		data, err := os.ReadFile(filepath.Join(config.SpecDir, "openapi", name+".json"))
		if err != nil {
			return err
		}
		var document OpenAPI
		if err := json.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("openapi/%s.json: %w", name, err)
		}
		openapi[name] = document
	}
	return nil
}

// Fails unless value has the shape of spec/schemas/<schema>.
func assertShape(t *testing.T, schema string, value any) {
	t.Helper()
	// Through JSON, so Go values compare as the JSON they stand for
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas[schema].Validate(instance); err != nil {
		t.Errorf("%s: %v\nin %s", schema, err, data)
	}
}

// Fails unless spec/openapi/<api>.json documents status for method on path.
func assertDocumented(t *testing.T, api, method, path string, status int) {
	t.Helper()
	raw, found := openapi[api].Paths[path][strings.ToLower(method)]
	var operation Operation
	if !found || json.Unmarshal(raw, &operation) != nil {
		t.Errorf("%s: %s %s isn't in the specification's OpenAPI", api, method, path)
		return
	}
	_, listed := operation.Responses[strconv.Itoa(status)]
	_, fallback := operation.Responses["default"]
	if !listed && !fallback {
		t.Errorf("%s: %s %s answered %d, which the specification doesn't list", api, method, path, status)
	}
}
