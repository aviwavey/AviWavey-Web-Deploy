import type { Product } from "./domain.js";

export const products = new Set<Product>(["avi", "aura"]);
export const providers = new Set(["google", "apple"] as const);

const allowedReturnPaths: Record<Product, readonly string[]> = {
  avi: ["/dashboard", "/complete-profile", "/home"],
  aura: ["/AuraAI/dashboard/", "/AuraAI/complete-profile/", "/AuraAI/"],
};

export function validatedReturnPath(product: Product, requested?: string): string {
  const fallback = product === "avi" ? "/dashboard" : "/AuraAI/dashboard/";
  if (!requested || !allowedReturnPaths[product].includes(requested)) return fallback;
  return requested;
}

export function parseProduct(value: unknown): Product {
  if (value === "avi" || value === "aura") return value;
  throw new Error("INVALID_PRODUCT");
}

export function publicAuthError(error: unknown): { status: number; body: { message: string; code: string } } {
  if(error instanceof Error&&error.message==='IDENTITY_DETAILS_LOCKED')return {status:409,body:{code:'IDENTITY_DETAILS_LOCKED',message:'Verified details are locked. Submit a correction request with evidence.'}};
  const code = error instanceof Error ? error.message : "";
  if (code.startsWith("Missing required configuration:") || code === "SESSION_SIGNING_SECRET must contain at least 32 characters.") {
    return { status: 503, body: { code: "SERVICE_NOT_CONFIGURED", message: "Sign-in is temporarily unavailable. Please try again shortly." } };
  }
  if(code==='REQUEST_TOO_LARGE')return {status:413,body:{code,message:'Choose a profile picture smaller than 2 MB.'}};
  if(error instanceof SyntaxError)return {status:400,body:{code:'INVALID_REQUEST',message:'Please check the information and try again.'}};
  if((error as {code?:string})?.code==='23505')return {status:409,body:{code:'DETAILS_ALREADY_IN_USE',message:'That username or number is already in use. Please check your details.'}};

  if (code === "LEGAL_CONSENT_REQUIRED" || code === "PASSWORD_TOO_SHORT" || code === "INVALID_PRODUCT") {
    return { status: 400, body: { code, message: "Please check the information and try again." } };
  }
  if (code === "EXPLICIT_LINK_REQUIRED") {
    return { status: 409, body: { code, message: "Sign in to your existing account first, then link this sign-in method in account security." } };
  }
  if(code==='INVALID_DISCIPLINES')return {status:400,body:{code,message:'Choose at least one discipline from the list.'}};
  if (code === "USERNAME_REQUIRED") return { status: 400, body: { code, message: "Choose a username." } };
  if (code === "USERNAME_ALREADY_IN_USE") return { status: 409, body: { code, message: "That username is already in use. Please choose another." } };
  if (code === "CONTACT_ALREADY_IN_USE") return { status: 409, body: { code, message: "That telephone number is already connected to another account." } };
  if (code === "GOOGLE_CLIENT_CONFIGURATION_ERROR") return { status: 503, body: { code, message: "This product's Google sign-in configuration needs updating." } };
  if (code === "GOOGLE_AUTHORIZATION_EXPIRED") return { status: 400, body: { code, message: "This Google sign-in attempt expired or was already used. Please start again." } };
  if (code === "GOOGLE_IDENTITY_INVALID") return { status: 401, body: { code, message: "Google returned an identity response that could not be verified." } };
  if (code === "TELEPHONE_VERIFICATION_REQUIRED") {
    return { status: 409, body: { code, message: "Verify this telephone number before completing your profile." } };
  }
  if (["INVALID_TELEPHONE", "INVALID_OR_EXPIRED_CODE"].includes(code)) {
    return { status: 400, body: { code, message: code === "INVALID_TELEPHONE" ? "Enter a telephone number with its country code." : "That verification code is invalid or expired." } };
  }
  if (code === "CHALLENGE_RATE_LIMITED") {
    return { status: 429, body: { code, message: "Please wait before requesting another code." } };
  }
  if (code === "SMS_PROVIDER_NOT_CONFIGURED" || code === "SMS_DELIVERY_FAILED") {
    return { status: 503, body: { code, message: "Telephone verification is temporarily unavailable." } };
  }
  // Only explicit identity/credential failures mean that sign-in was rejected.
  // An unrecognised database/provider/runtime failure must never masquerade as
  // a bad password or establish an authenticated session.
  const rejected = new Set(["AUTHENTICATION_FAILED", "ACCOUNT_ALREADY_EXISTS", "PROVIDER_ALREADY_LINKED", "OAUTH_STATE_INVALID", "OAUTH_PROVIDER_INVALID"]);
  const invalidTokens = new Set(["ERR_JWT_EXPIRED", "ERR_JWT_INVALID", "ERR_JWS_INVALID", "ERR_JWS_SIGNATURE_VERIFICATION_FAILED", "ERR_JWT_CLAIM_VALIDATION_FAILED", "ERR_JOSE_ALG_NOT_ALLOWED"]);
  if (rejected.has(code) || invalidTokens.has(String((error as { code?: unknown } | null)?.code ?? ""))) {
    return { status: 401, body: { code: "AUTHENTICATION_FAILED", message: "We could not complete that sign-in request." } };
  }
  return { status: 503, body: { code: "AUTH_SERVICE_UNAVAILABLE", message: "Sign-in is temporarily unavailable. Please try again shortly." } };
}

/** One bounded, sanitised record for support; never include an exception, URL,
 * SQL text, cookie, token, provider payload, email or account identifier. */
export function authFailureResponse(error: unknown, requestUrl: string, requestId: string, method = "GET") {
  const failure = publicAuthError(error);
  let url: URL;
  try { url = new URL(requestUrl, "https://auth.invalid"); } catch { url = new URL("/", "https://auth.invalid"); }
  const path = url.searchParams.get("path") || url.pathname.replace(/^\/api\/auth\/?/, "");
  const allowedRoutes = new Set(["start", "callback", "session", "login", "register", "health", "config", "logout", "settings", "profile", "complete-profile", "creative-profile", "methods", "link", "password/add", "telephone", "telephone/start", "telephone/verify"]);
  const route = allowedRoutes.has(path) ? path : "other";
  const callback = url.pathname.endsWith("/callback") || url.searchParams.get("path") === "callback";
  const unavailable = failure.status >= 500;
  // OAuth entry is a full-page browser navigation, not a JSON client request.
  const browserStart = method === "GET" && url.searchParams.get("product") === "avi" && (url.pathname.endsWith("/start") || url.searchParams.get("path") === "start");
  const redirectToSignIn = callback || (browserStart && unavailable);
  const name = error instanceof Error ? error.name : "";
  const databaseCodes = new Set(["08000", "08001", "08003", "08004", "08006", "08007", "08P01", "28P01", "42P01", "42703", "53000", "53300", "53400", "57P01", "57P02", "57P03"]);
  const database = name === "NeonDbError" || databaseCodes.has(String((error as { code?: unknown } | null)?.code ?? ""));
  const category = !unavailable ? "rejected" : failure.body.code === "SERVICE_NOT_CONFIGURED" ? "configuration" : database ? "database" : ["AbortError", "TimeoutError"].includes(name) ? "timeout" : "service";
  const headers: Record<string, string> = { "Cache-Control": "no-store", "X-Request-Id": requestId };
  const location = redirectToSignIn ? "/home?" + new URLSearchParams({ authError: unavailable ? "unavailable" : "retry", requestId }).toString() : undefined;
  if (location) headers.Location = location;
  return {
    status: redirectToSignIn ? 303 : failure.status,
    headers,
    location,
    body: { ...failure.body, requestId },
    diagnostic: { event: "auth_failure", requestId, route, category, status: failure.status, code: failure.body.code },
  };
}
