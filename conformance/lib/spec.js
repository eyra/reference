// The machine-readable parts of the specification (../../spec), so the tests check shapes
// against the same definitions as the prose.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

const specDir = new URL("../../spec/", import.meta.url);
const read = (path) => JSON.parse(readFileSync(new URL(path, specDir), "utf8"));

const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
addFormats(ajv);
for (const file of readdirSync(new URL("schemas/", specDir))) {
  ajv.addSchema(read(`schemas/${file}`), file);
}

/** Asserts `value` has the shape of spec/schemas/<schema>. */
export function assertShape(schema, value) {
  const validate = ajv.getSchema(schema);
  assert.ok(validate, `no schema ${schema}`);
  assert.ok(validate(value), `${schema}: ${ajv.errorsText(validate.errors)} in ${JSON.stringify(value)}`);
}

const openapi = {
  "identity-provider": read("openapi/identity-provider.json"),
  "survey-host": read("openapi/survey-host.json"),
  next: read("openapi/next.json"),
};

/** Asserts spec/openapi/<api>.json documents `status` for `method` on `path`. */
export function assertDocumented(api, method, path, status) {
  const operation = openapi[api].paths[path]?.[method.toLowerCase()];
  assert.ok(operation, `${api}: ${method} ${path} isn't in the specification's OpenAPI`);
  assert.ok(
    String(status) in operation.responses || "default" in operation.responses,
    `${api}: ${method} ${path} answered ${status}, which the specification doesn't list`,
  );
}
