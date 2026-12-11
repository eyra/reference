// HTTP as the tests need it: no automatic redirects, cookies passed by hand.

/** A response as { status, headers, body, location, cookies }. */
export async function request(url, { method = "GET", form, headers = {}, cookie } = {}) {
  const init = { method, redirect: "manual", headers: { ...headers } };
  if (form) {
    init.body = new URLSearchParams(form).toString();
    init.headers["content-type"] = "application/x-www-form-urlencoded";
  }
  if (cookie) init.headers.cookie = cookie;

  const response = await fetch(url, init);
  return {
    status: response.status,
    headers: response.headers,
    body: await response.text(),
    location: response.headers.get("location"),
    // Each Set-Cookie header as { name, value, attributes: { lowercased name: value } }
    cookies: response.headers.getSetCookie().map(parseSetCookie),
  };
}

export const get = (url, options) => request(url, options);
export const post = (url, form, options = {}) => request(url, { ...options, method: "POST", form });

/** A Location, absolute against the URL it came from. */
export const resolve = (location, base) => new URL(location, base).toString();

export const query = (url) => Object.fromEntries(new URL(url).searchParams);

function parseSetCookie(header) {
  const [pair, ...attributes] = header.split(";").map((part) => part.trim());
  const [name, ...value] = pair.split("=");
  return {
    name,
    value: value.join("="),
    attributes: Object.fromEntries(
      attributes.map((attribute) => {
        const [key, ...rest] = attribute.split("=");
        return [key.toLowerCase(), rest.join("=") || true];
      }),
    ),
  };
}

/** Awaits `done()` for up to `ms`, checking every 50 ms. */
export async function eventually(done, ms = 5000) {
  const until = Date.now() + ms;
  while (!(await done())) {
    if (Date.now() > until) return false;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return true;
}
