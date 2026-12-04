import {guardModules} from '../src/ModuleAccess.mjs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import {assetCatalogueService} from '../src/AssetCatalogue.mjs';
import { assetPreviewService } from '../src/AssetPreviewService.mjs';

export default async function handler(incoming: IncomingMessage, outgoing: ServerResponse) {
 if(!await guardModules(incoming,outgoing,["assets"]))return;

  try {
    const url = new URL(incoming.url || '/', 'https://localhost');
    const catalogue=url.pathname==='/api/asset-catalogue'||url.searchParams.get('catalogue')==='1';
    const route = url.searchParams.get('route');
    if(catalogue){url.searchParams.delete('catalogue');url.searchParams.delete('route');}
    else {if (route !== null) url.pathname = '/api/asset-preview/' + route;url.search = '';}
    const request=new Request(url,{method:incoming.method||'GET'});
    const result = catalogue?await assetCatalogueService(request):await assetPreviewService(request);
    if (!result) { outgoing.statusCode = 404; outgoing.end(); return; }
    outgoing.statusCode = result.status;
    result.headers.forEach((value: string, key: string) => outgoing.setHeader(key, value));
    if (incoming.method !== 'HEAD' && result.body) await pipeline(Readable.fromWeb(result.body as Parameters<typeof Readable.fromWeb>[0]), outgoing);
    else outgoing.end();
  } catch {
    if (outgoing.headersSent) { outgoing.destroy(); return; }
    outgoing.statusCode = 502;
    outgoing.setHeader('content-type', 'application/json');
    outgoing.end(JSON.stringify({ message: 'The preview is temporarily unavailable. Please retry.' }));
  }
}
