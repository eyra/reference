// The specification says nothing about a backend's own pages: how a member signs in at the
// identity provider, or how a participant answers a questionnaire. The tests that need those
// steps go through this driver, which knows the pages of the backends in this repository.
// To test another backend, write a driver with the same two functions for its pages.
import { post, resolve } from "./http.mjs";

const attribute = (html, pattern) => html.match(pattern)?.[1]?.replaceAll("&amp;", "&");

/**
 * Signs in as `sub` with `email` on the identity provider's page at `pageUrl` (the answer to
 * the authorization request). Returns the provider's response to the sign-in.
 */
export async function signIn(pageUrl, page, { sub, email }) {
  const action = attribute(page.body, /<form method="post" action="([^"]+)"/);
  const requestId = attribute(page.body, /name="request" value="([^"]+)"/);
  return post(resolve(action, pageUrl), { request: requestId, sub, email });
}

/**
 * Answers the questionnaire at `url` so it ends in `status` ("completed", "incomplete" or
 * "unavailable", the last as a screen-out), with the launching browser's `cookie`. Returns
 * the host's response.
 */
export async function answer(url, cookie, status) {
  const action = { completed: "complete", incomplete: "stop", unavailable: "screenout" }[status];
  return post(url, { action }, { cookie });
}

/** The reason the driver's screen-out gives with `unavailable`. */
export const SCREENOUT_REASON = "screenout";
