// Read-only, fixed-host catalogue adapter. No supplier secrets, orders or user files.
const TYPES = Object.freeze({
 material: ['Material','3D','3D & spatial design / Architecture & interiors / Games / Product & industrial design'],
 hdri: ['HDRI','3D','3D & spatial design / Film & video / Photography / Games'],
 '3d-model': ['Model','3D','3D & spatial design / Games / Animation & motion graphics / Architecture & interiors'],
 'plain-image': ['Photo','Photo','Photography / Graphic design / Marketing & promotion'],
 brush: ['Brush','Graphics','Graphic design / Illustration & comics / Art & crafts'],
 decal: ['Texture','3D','3D & spatial design / Games / Graphic design'],
 atlas: ['Texture','3D','3D & spatial design / Games / Graphic design'],
 terrain: ['Model','3D','3D & spatial design / Games / Landscape & garden design'],
 'hdri-element': ['HDRI','3D','3D & spatial design / Film & video'],
 substance: ['Material','3D','3D & spatial design / Architecture & interiors / Product & industrial design'],
});
const safeText = (v,n=300) => typeof v==='string' ? v.replace(/[\u0000-\u001f]/g,' ').trim().slice(0,n) : '';
function safeUrl(value,hosts,path) {
 try { const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&hosts.includes(u.hostname)&&(!path||path(u))?u.href:''; } catch { return ''; }
}
export function normaliseAmbientAsset(raw) {
 if(!raw||typeof raw!=='object'||!/^[a-zA-Z0-9_-]{1,100}$/.test(raw.id)||!Object.hasOwn(TYPES,raw.type))return null;
 const [assetType,mediaCategory,discipline]=TYPES[raw.type];
 const thumbs=raw.thumbnails&&typeof raw.thumbnails==='object'?raw.thumbnails:{};
 const previewUrl=['512-PNG','512-WEBP','1024-PNG','256-PNG'].map(k=>safeUrl(thumbs[k],['acg-media.struffelproductions.com'],u=>u.pathname.startsWith('/file/ambientCG-Web/media/thumbnail/'))).find(Boolean);
 const downloads=(Array.isArray(raw.downloads)?raw.downloads:[]).slice(0,64).flatMap(d=>{
  if(!d||typeof d!=='object')return [];
  const url=safeUrl(d.url,['ambientcg.com'],u=>u.pathname==='/get'&&/^[\w .-]{1,200}$/.test(u.searchParams.get('file')||''));
  const label=safeText(d.attributes,80),format=safeText(d.extension,16).toUpperCase();
  return url&&label&&/^(ZIP|EXR|HDR|PNG|JPG|JPEG|BLEND|GLB|GLTF|OBJ|FBX|SBSAR|SBS)$/.test(format)
   ?[{label,format,url,...(Number.isSafeInteger(d.size)&&d.size>=0?{bytes:d.size}:{})}]:[];
 }).slice(0,32);
 if(!previewUrl||!downloads.length)return null;
 const tags=(Array.isArray(raw.tags)?raw.tags:[]).map(v=>safeText(v,80)).filter(Boolean).slice(0,30);
 return {
  id:'ambientcg-'+raw.id,module:'assets',section:'Resources',title:safeText(raw.title,160)||raw.id,
  description:safeText(raw.shortDescription,1000)||assetType+' from ambientCG. Choose the supplied resolution and format; full files remain hosted by the source.',
  location:'',discipline,price:'0',creator:'',visible:true,sample:false,curated:true,files:[],rooms:[],services:[],
  mediaCategories:mediaCategory==='3D'&&['Material','Texture'].includes(assetType)?['3D','Graphics','Photo']:[mediaCategory],
  fields:{mediaCategory,assetType,format:[...new Set(downloads.map(d=>d.format))].join(', '),licence:'CC0-1.0',rights:'CC0-1.0',access:'Free download',coverImage:previewUrl,previewMode:'image',suggestedKeywords:tags.join(', '),provider:'ambientCG',providerAssetId:raw.id},
  source:{creator:'ambientCG',url:'https://ambientcg.com/a/'+raw.id,license:'CC0-1.0',licenseUrl:'https://docs.ambientcg.com/license/',downloadUrl:downloads[0].url,downloadLabel:'Choose download format',previewUrl,previewKind:'image',previewLabel:'Source preview render · choose a full file below',fileCount:0,downloads},
 };
}
export function ambientQuery(params) {
 const q=(params.get('q')||'').trim(),id=params.get('id')||'',ids=id.split(','),kind=params.get('kind')||'',offsetText=params.get('offset')||'0';
 if(q.length>120||!(/^\d{1,5}$/.test(offsetText))||Number(offsetText)>10000||(id&&(ids.length>24||ids.some(value=>!/^[a-zA-Z0-9_-]{1,100}$/.test(value)))))throw Error('Invalid catalogue request.');
 const types=Object.keys(TYPES).filter(t=>!kind||TYPES[t][0]===kind);
 if(!types.length)return null; // Unsupported resource types have no ambientCG results.
 const url=new URL('https://ambientcg.com/api/v3/assets');
 url.search=new URLSearchParams({limit:'24',offset:id?'0':offsetText,sort:'latest',include:'type,title,tags,thumbnails,downloads,shortDescription',...(id?{id}:{type:types.join(','),...(q?{q}:{})})}).toString();
 return url;
}
async function readJson(response) {
 if(!response.ok||!response.headers.get('content-type')?.includes('json'))throw Error('Source unavailable.');
 if(Number(response.headers.get('content-length'))>2*1024*1024)throw Error('Source response too large.');
 const reader=response.body?.getReader();if(!reader)throw Error('Empty response.');
 const decoder=new TextDecoder();let bytes=0,text='';
 try{for(;;){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>2*1024*1024)throw Error('Source response too large.');text+=decoder.decode(value,{stream:true});}text+=decoder.decode();return JSON.parse(text);}
 finally { await reader.cancel().catch(()=>{});reader.releaseLock(); }
}
export function createAssetCatalogue({fetcher=fetch,now=Date.now}={}) {
 const cache=new Map(),pending=new Map();const ttl=6*60*60*1000,maxAge=24*60*60*1000;
 const reply=(body,status=200)=>Response.json(body,{status,headers:{'cache-control':'private, no-store','x-content-type-options':'nosniff'}});
 return async request=>{
  if(!['GET','HEAD'].includes(request.method))return reply({message:'Method not allowed.'},405);
  let url;try{url=ambientQuery(new URL(request.url).searchParams);}catch{return reply({message:'Invalid catalogue request.'},400);}
  if(!url)return reply({provider:'ambientCG',items:[],total:0,nextOffset:null});
  const key=url.search,previous=cache.get(key);
  const finish=entry=>reply({...entry.data,stale:now()-entry.at>=ttl,checkedAt:new Date(entry.at).toISOString()});
  if(previous&&now()-previous.at<ttl)return finish(previous);
  try{
   if(!pending.has(key)){
    if(pending.size>=8)return reply({message:'Catalogue is busy. Please retry shortly.'},429);
    const task=(async()=>{
     const raw=await readJson(await fetcher(url,{redirect:'error',headers:{accept:'application/json','User-Agent':'AVIWavey-AssetLibrary/1.0 (+https://aviwavey.com)'},signal:AbortSignal.timeout(12000)}));
     if(!raw||!Array.isArray(raw.assets)||raw.assets.length>24||!Number.isSafeInteger(raw.totalResults)||raw.totalResults<0)throw Error('Unexpected catalogue response.');
     const items=raw.assets.map(normaliseAmbientAsset).filter(Boolean),offset=Number(url.searchParams.get('offset'));
     const data={provider:'ambientCG',items,total:raw.totalResults,excluded:raw.assets.length-items.length,nextOffset:!url.searchParams.has('id')&&raw.assets.length>0&&offset+raw.assets.length<raw.totalResults?offset+raw.assets.length:null};
     const entry={at:now(),data};if(cache.size>=48)cache.delete(cache.keys().next().value);cache.set(key,entry);return entry;
    })();pending.set(key,task);task.finally(()=>pending.delete(key)).catch(()=>{});
   }
   return finish(await pending.get(key));
  }catch{
   if(previous&&now()-previous.at<maxAge)return finish(previous);
   return reply({provider:'ambientCG',message:'The source catalogue is temporarily unavailable. Your saved listings are unchanged. Please retry.'},502);
  }
 };
}
export const assetCatalogueService=createAssetCatalogue();
