export declare function readSessionPicture(
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => PromiseLike<readonly Record<string, unknown>[]>,
  userId: string,
  fallback?: string,
): Promise<string | undefined>;
