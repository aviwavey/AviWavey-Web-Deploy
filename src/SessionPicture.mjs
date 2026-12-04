/** Optional display enrichment only. Call after authenticating an active account.
 * The private profile is already loaded; do not read it again or alter schema. */
export async function readSessionPicture(sql, userId, fallback) {
  try {
    const rows = await sql`SELECT profile_picture_key FROM public_profiles WHERE user_id=${userId} LIMIT 1`;
    const picture = rows[0]?.profile_picture_key;
    return typeof picture === 'string' && picture ? picture : fallback;
  } catch {
    // A missing/unavailable public profile must not invalidate the verified session.
    return fallback;
  }
}
