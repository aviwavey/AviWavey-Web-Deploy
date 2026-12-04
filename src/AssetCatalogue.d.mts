export function assetCatalogueService(request: Request): Promise<Response>;
export function createAssetCatalogue(options?: {fetcher?: typeof fetch;now?:()=>number}): (request:Request)=>Promise<Response>;
export function normaliseAmbientAsset(raw:unknown): unknown;
export function ambientQuery(params:URLSearchParams):URL|null;
