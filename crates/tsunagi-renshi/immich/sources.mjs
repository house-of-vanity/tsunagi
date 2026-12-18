import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { lstat, mkdir, opendir, readFile, readdir, realpath, rename, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, parse, relative, sep } from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';

export const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
const check = ok => { if (!ok) throw Error('Invalid external folder'); };
const inspect = path => lstat(path).catch(e => { if (e.code !== 'ENOENT') throw e; });
const inside = (parent,path) => {
  const part = relative(parent,path);
  return part !== '..' && !part.startsWith('..'+sep) && !isAbsolute(part);
};
const home = data => data+'.sources';
const meta = folder => join(folder,'.renshi');
const aliasFor = (data,id) => join(home(data),id);
const same = (a,b) => relative(a,b) === '';

async function readJson(path) {
  const info = await inspect(path);
  check(info?.isFile() && info.size <= 32768);
  return JSON.parse(await readFile(path,'utf8'));
}

async function save(path,value) {
  const tmp = path+'.'+randomUUID()+'.tmp';
  await writeFile(tmp,JSON.stringify(value),{flag:'wx',flush:true,mode:0o600});
  await rename(tmp,path);
}

async function marker(path) {
  check((await lstat(path)).isDirectory() && (await lstat(meta(path))).isDirectory());
  const volume = await readJson(join(meta(path),'volume.json'));
  check(volume.version === 1 && typeof volume.id === 'string' && uuid.test(volume.id));
  return volume.id;
}

export async function listSources(data) {
  const root = home(data);
  const info = await inspect(root);
  if (!info) return [];
  check(info.isDirectory());
  const result = [];
  for (const name of await readdir(root)) {
    if (!name.endsWith('.json') || !uuid.test(name.slice(0,-5))) continue;
    const source = await readJson(join(root,name));
    check(source.id+'.json' === name && isAbsolute(source.path) && source.name.length <= 120);
    result.push({...source,alias:aliasFor(data,source.id)});
  }
  return result;
}

async function present(source,path = source.path) {
  try {
    return await marker(path) === source.id && same(await realpath(path),path) &&
      (await stat(path)).dev === source.device;
  } catch { return false; }
}

async function linkSource(source) {
  const existing = await inspect(source.alias);
  if (existing) {
    check(existing.isSymbolicLink());
    if (same(await realpath(source.alias).catch(()=>''),source.path)) return;
    await unlink(source.alias);
  }
  await symlink(source.path,source.alias,'junction');
}

export async function attach(data,folder,ownerId,libraries) {
  check(isAbsolute(folder) && !same(parse(folder).root,folder));
  check(process.platform !== 'win32' || /^[a-z]:\\/i.test(folder));
  check((await lstat(folder)).isDirectory() && same(await realpath(folder),folder));
  const sources = await listSources(data);
  const info = await inspect(meta(folder));
  const id = info ? await marker(folder) : randomUUID();
  const prior = sources.find(entry=>entry.id===id);
  check(prior || sources.length < 256);
  if (prior) {
    check(prior.ownerId === ownerId);
    check(same(prior.path,folder) || !await present(prior));
  }
  for (const exclude of [await realpath(dirname(data)),await realpath(data),await realpath(join(data,'library')),
    ...sources.filter(s=>s.id!==id).map(s=>s.path)]) {
    check(!inside(exclude,folder) && !inside(folder,exclude));
  }
  const device = (await stat(folder)).dev;
  if (!info) {
    await mkdir(meta(folder));
    await writeFile(join(meta(folder),'volume.json'),JSON.stringify({version:1,id}),{flag:'wx',flush:true});
  }
  // An imported marker never chooses a database id belonging to another library.
  const existing = await libraries.get(id);
  const alias = aliasFor(data,id);
  if (existing) check(existing.ownerId === ownerId && existing.importPaths[0] === alias);
  const label = basename(folder).slice(0,100);
  const name = prior?.name ?? (sources.some(s=>s.name===label) ? label+' · '+id.slice(0,6) : label);
  const source = {id,ownerId,device,name,path:folder,alias};
  await mkdir(home(data),{recursive:true});
  await linkSource(source);
  if (!existing) await libraries.create({id,ownerId,name,importPaths:[alias],exclusionPatterns:['**/.renshi/**']});
  await save(alias+'.json',source);
  return source;
}

// Check known relative locations only. A matching letter or label alone never grants access.
export async function reconnect(data,source) {
  if (!await present(source)) {
    if ((await inspect(source.alias))?.isSymbolicLink()) await unlink(source.alias);
    if (process.platform !== 'win32') return false;
    const rest = source.path.slice(2);
    for (const letter of 'DEFGHIJKLMNOPQRSTUVWXYZABC') {
      const candidate = letter+':'+rest;
      if (same(candidate,source.path) || !await present(source,candidate)) continue;
      source.path = candidate;
      await save(aliasFor(data,source.id)+'.json',source);
      break;
    }
    if (!await present(source)) return false;
  }
  await linkSource(source);
  return true;
}

export async function availability(data,assets) {
  if (!assets.length) return [];
  const sources = new Map((await listSources(data)).map(s=>[s.id,s]));
  const online = new Map();
  const result = [];
  for (const {id,libraryId,originalPath} of assets) {
    const source = sources.get(libraryId);
    if (!source || !inside(source.alias,originalPath)) continue;
    if (!online.has(libraryId)) online.set(libraryId,await present(source));
    const available = online.get(libraryId) && await accessible(source,originalPath);
    result.push({id,name:source.name,offline:!available});
  }
  return result;
}

async function accessible(source,path) {
  try {
    const expected = join(source.path,relative(source.alias,path));
    return (await lstat(path)).isFile() && same(await realpath(path),expected);
  } catch { return false; }
}

export function managed(data,path) {
  if (!data || !path || !inside(home(data),path)) return false;
  return uuid.test(relative(home(data),path).split(sep)[0]);
}

export async function onlineFile(data,path) {
  if (!managed(data,path)) return true;
  const [id] = relative(home(data),path).split(sep);
  const source = await readJson(aliasFor(data,id)+'.json');
  return source.id === id && await present(source) && await accessible({...source,alias:aliasFor(data,id)},path);
}

async function* walk(root,accept,dir='') {
  for await (const entry of await opendir(join(root,dir))) {
    if (entry.name.startsWith('.') || entry.isSymbolicLink() ||
        /^(?:@eaDir|#recycle|#snapshot|\$RECYCLE.BIN|System Volume Information)$/i.test(entry.name)) continue;
    const name=join(dir,entry.name);
    if (entry.isDirectory()) yield* walk(root,accept,name);
    else if (entry.isFile() && accept(entry.name)) yield name;
  }
}

// The portable index is an inventory, never a list of paths to open. Only
// locally enumerated files can enter the Immich queue. Do not reconcile
// missing paths as deletions, even after a complete walk.
export async function scan(data,source,accept,sync) {
  check(await present(source) && same(await realpath(source.alias),source.path));
  const file=join(meta(source.path),'index.sqlite');
  const info=await inspect(file);
  check(!info || (info.isFile() && info.nlink === 1));
  const index = new DatabaseSync(file,{allowExtension:false,defensive:true,timeout:1000});
  let count=0;
  try {
    index.exec('PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, size INTEGER, modified INTEGER) WITHOUT ROWID');
    const record = index.prepare('INSERT OR REPLACE INTO files VALUES (?,?,?)');
    const previous = index.prepare('SELECT size,modified FROM files WHERE path=?');
    const batch = [];
    async function flush() {
      if (!batch.length) return;
      check(await present(source));
      await sync(batch);
      index.exec('BEGIN IMMEDIATE');
      try {
        for(const entry of batch) record.run(entry.name,entry.size,entry.modified);
        index.exec('COMMIT');
      } catch(error) {
        index.exec('ROLLBACK');
        throw error;
      }
      count+=batch.length;
      batch.length=0;
    }
    for await(const name of walk(source.alias,accept)) {
      const path=join(source.alias,name);
      const attr=await lstat(path);
      check(attr.isFile());
      const modified=attr.mtime.getTime();
      const last=previous.get(name);
      batch.push({path,name,modified,size:attr.size,unknown:!last,changed:!!last && (last.size!==attr.size || last.modified!==modified)});
      if (batch.length>=64) {
        await flush();
        await pause(100);
      }
    }
    await flush();
    return count;
  } finally { index.close(); }
}

export function microConfig(config) {
  const image=config.image;
  return {...config,image:{...image,thumbnail:{...image.thumbnail,size:96,quality:40,format:'webp',fit:'inside'}}};
}

// Only remove generated large previews with a matching managed path. The
// permanent thumbnail, uploads, edited renders and originals are never eligible.
export async function trimCache(base,entries,limit) {
  const candidates = [];
  let total=0;
  for (const entry of entries) {
    if (!entry.ready || !inside(base,entry.path) || !/[_-]preview\.(jpeg|jpg|webp|avif)$/i.test(entry.path)) continue;
    const info=await inspect(entry.path);
    if (!info?.isFile()) continue;
    total+=info.size;
    candidates.push({...entry,size:info.size});
  }
  const removed=[];
  for(const entry of candidates.sort((a,b)=>a.used-b.used)) {
    if (total<=limit) break;
    const actual=await realpath(entry.path);
    if (!inside(await realpath(base),actual)) continue;
    await unlink(entry.path);
    removed.push(entry.path);
    total-=entry.size;
  }
  return removed;
}

export async function folderStatus(data,ownerId) {
  const sources = (await listSources(data)).filter(s=>s.ownerId===ownerId);
  return Promise.all(sources.map(async source => {
    const {id,name,path,alias}=source;
    const state=await readJson(alias+'.state').catch(()=>({count:0,status:'Waiting'}));
    return {id,name,path,count:state.count,status:await present(source) ? state.status : 'Offline'};
  }));
}

export async function scheduleScan(data,source,service) {
  const previous=await readJson(source.alias+'.state').catch(()=>({count:0}));
  await save(source.alias+'.state',{count:previous.count,status:'Waiting'});
  await service.queueScan(source.id);
}

export async function scanLibrary(service,data,library,accept) {
  const sources=await listSources(data);
  const source=sources.find(s=>s.id===library.id && s.ownerId===library.ownerId);
  check(source && source.alias===library.importPaths[0]);
  const state=source.alias+'.state';
  const previous=await readJson(state).catch(()=>({count:0}));
  if (!await present(source)) return;
  await save(state,{count:previous.count,status:'Indexing'});
  let processed=0;
  try {
    await scan(data,source,accept,async files=>{
      const stored=await service.assetRepository.db.selectFrom('asset')
        .select(['id','originalPath','thumbhash','fileModifiedAt'])
        .where('libraryId','=',source.id).where('originalPath','in',files.map(f=>f.path)).execute();
      const indexed=new Map(stored.map(a=>[a.originalPath,a]));
      const add=[],refresh=[];
      for(const file of files) {
        const asset=indexed.get(file.path);
        if (!asset) add.push(file.path);
        else if (file.changed || !asset.thumbhash || (file.unknown && file.modified!==asset.fileModifiedAt.getTime())) refresh.push(asset.id);
      }
      if (add.length) await service.handleSyncFiles({libraryId:source.id,paths:add});
      if (refresh.length) await service.queuePostSyncJobs(refresh);
      processed+=files.length;
      if (processed%512===0) await save(state,{count:processed,status:'Indexing'});
    });
    const stats=await service.libraryRepository.getStatistics(source.id);
    await save(state,{count:Number(stats.photos)+Number(stats.videos),status:'Connected'});
    await service.libraryRepository.update(source.id,{refreshedAt:new Date()});
  } catch(error) {
    await save(state,{count:Math.max(previous.count,processed),status:'Scan paused'});
    throw error;
  }
}

// Only the Immich worker holding its library lock monitors removable media.
// No recursive drive discovery. Queue a delta pass on startup and reconnection.
export function monitor(service,data) {
  const connected=new Set();
  let stopped=false, timer, lastTrim=0;
  async function poll() {
    try {
      const sources=await listSources(data);
      for(const source of sources) {
        if (stopped) return;
        try {
          if (!await reconnect(data,source)) connected.delete(source.id);
          else if (!connected.has(source.id)) {
            await scheduleScan(data,source,service);
            connected.add(source.id);
          }
        } catch { connected.delete(source.id); }
      }
      if (sources.length && Date.now()-lastTrim>=60000) {
        lastTrim=Date.now();
        await evict(service,data);
      }
    } catch { service.logger.warn('Renshi external library check paused'); }
    finally { if (!stopped) timer=setTimeout(poll,10000); }
  }
  timer=setTimeout(poll,1500);
  return ()=>{ stopped=true; clearTimeout(timer); };
}

export async function visibleSources(service,data,ownerId,ids) {
  check(Array.isArray(ids) && ids.length<=128 && ids.every(id=>typeof id==='string' && uuid.test(id)));
  if (!ids.length || !await inspect(home(data))) return [];
  const assets=await service.assetRepository.db.selectFrom('asset')
    .select(['id','libraryId','originalPath']).where('id','in',ids)
    .where('ownerId','=',ownerId).where('libraryId','is not',null)
    .where('deletedAt','is',null).where('visibility','in',['timeline','archive']).execute();
  return availability(data,assets);
}

// Disposable LRU metadata for generated large previews. Jobs still processing
// a preview keep it pinned until the configured ML stages have consumed it.
function cache(data,fn) {
  const db=new DatabaseSync(join(home(data),'cache.sqlite'),{timeout:1000});
  try {
    db.exec('CREATE TABLE IF NOT EXISTS previews(id TEXT PRIMARY KEY, path TEXT UNIQUE, bytes INTEGER, used INTEGER); CREATE INDEX IF NOT EXISTS by_access ON previews(used)');
    return fn(db);
  } finally { db.close(); }
}

export async function registerPreview(data,asset,files) {
  if (!managed(data,asset.originalPath)) return;
  const file=files.find(f=>f.type==='preview' && !f.isEdited);
  if (!file) return;
  const info=await stat(file.path);
  cache(data,db=>db.prepare('INSERT OR REPLACE INTO previews VALUES (?,?,?,?)').run(asset.id,file.path,info.size,Date.now()));
}

async function evict(service,data) {
  const limit=512*1024*1024;
  const {total,rows}=cache(data,db=>{
    const total=db.prepare('SELECT sum(bytes) AS total FROM previews').get().total ?? 0;
    return {total,rows:total<=limit?[]:db.prepare('SELECT * FROM previews ORDER BY used LIMIT 512').all()};
  });
  if (!rows.length) return;
  const {machineLearning:ml}=await service.getConfig({withCache:true});
  const statuses=await service.assetRepository.db.selectFrom('asset')
    .leftJoin('asset_job_status as jobs','jobs.assetId','asset.id')
    .leftJoin('smart_search as search','search.assetId','asset.id')
    .select(['asset.id','asset.originalPath','jobs.facesRecognizedAt','jobs.ocrAt','search.assetId as embedded'])
    .where('asset.id','in',rows.map(r=>r.id)).execute();
  const byId=new Map(statuses.map(row=>[row.id,row]));
  const candidates=[];
  const pinned=[];
  const stale=[];
  for(const entry of rows) {
    const asset=byId.get(entry.id);
    if (!asset || !await inspect(entry.path)) {stale.push(entry.path);continue;}
    if (!managed(data,asset.originalPath) || !basename(entry.path).startsWith(entry.id+'_preview.')) continue;
    const ready=!ml.enabled || ((!ml.clip.enabled || asset.embedded) &&
      (!ml.facialRecognition.enabled || asset.facesRecognizedAt) && (!ml.ocr.enabled || asset.ocrAt));
    if (ready) candidates.push({...entry,ready:true});
    else pinned.push(entry.id);
  }
  const bytes=candidates.reduce((n,r)=>n+r.bytes,0);
  const removed=await trimCache(join(data,'library','thumbs'),candidates,Math.max(0,bytes-(total-limit)));
  cache(data,db=>{
    const defer=db.prepare('UPDATE previews SET used=? WHERE id=?');
    for (const id of pinned) defer.run(Date.now(),id);
    const del=db.prepare('DELETE FROM previews WHERE path=?');
    for (const path of [...removed,...stale]) del.run(path);
  });
}

export async function previewFallback(service,data,id,originalPath,path,size,edited,jobName) {
  if (!managed(data,originalPath) || size==='thumbnail') return;
  const online=await onlineFile(data,originalPath);
  if (size==='fullsize' && online) return;
  if (size==='preview' && path && await inspect(path)) {
    cache(data,db=>db.prepare('UPDATE previews SET used=? WHERE id=?').run(Date.now(),id));
    return;
  }
  if (online) {
    // No upload source or notification flag. Refill only the image cache,
    // without re-running face recognition, search indexing or OCR.
    await service.jobRepository.queue({name:jobName,data:{id}});
  }
  return (await service.assetRepository.getForThumbnail(id,'thumbnail',edited)).path;
}
