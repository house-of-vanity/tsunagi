// Opt-in test against a prepared Windows bundle. Uses only synthetic pictures
// and private temporary directories, without a running server or personal DB.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, rename, rm, stat, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, delimiter } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';

const bundle=resolve(process.argv[2]);
const dist=resolve(process.argv[3] ?? bundle,'server/dist');
const load=path=>import(pathToFileURL(join(dist,path)).href);
const root=await mkdtemp(join(tmpdir(),'renshi-native-'));
try {
  const data=join(root,'state','profile');
  const folder=join(root,'external');
  const media=join(data,'library');
  await mkdir(media,{recursive:true});
  await mkdir(folder);
  process.env.PATH=join(bundle,'bin')+delimiter+process.env.PATH;
  process.env.IMMICH_MEDIA_LOCATION=media;
  process.env.RENSHI_PROFILE='ab'.repeat(32);
  const external=await load('controllers/sources.mjs');
  const {LibraryService}=await load('services/library.service.js');
  const {MediaRepository}=await load('repositories/media.repository.js');
  const {CryptoRepository}=await load('repositories/crypto.repository.js');
  const {JobStatus}=await load('enum.js');
  const {THUMBNAIL_DECODING_TIER}=await load('constants.js');
  const logger={setContext(){},debug(){},log(){},warn(){},verbose(){},error(message){throw Error(message);}};
  const codec=new MediaRepository(logger);
  const ownerId=randomUUID();
  const file=join(folder,'landscape.jpg');
  execFileSync(join(bundle,'bin/ffmpeg.exe'),['-loglevel','error','-f','lavfi','-i','testsrc2=size=1280x720','-frames:v','1',file],{windowsHide:true});
  const original=await readFile(file);
  let library;
  const rows=[];
  const jobs=[];
  // Exercise the real compiled scan handler, normal importer, follow-up job
  // selection and native image codec. Only the DB and event sinks stay local.
  const worker=Object.assign(Object.create(LibraryService.prototype),{
    logger,cryptoRepository:Object.create(CryptoRepository.prototype),storageRepository:{stat},
    libraryRepository:{get:async()=>library,create:async x=>library=x,update:async()=>{},getStatistics:async()=>({photos:rows.length,videos:0})},
    eventRepository:{emit:async()=>{}},jobRepository:{queueAll:async items=>jobs.push(...items)},
    assetRepository:{
      db:{selectFrom(){return this;},select(){return this;},where(){return this;},execute:async()=>rows},
      createAll:async assets=>assets.map(a=>{const id=randomUUID(); rows.push({...a,id});return id;}),
    },
  });
  const source=await external.attach(data,folder,ownerId,worker.libraryRepository);
  const scan=()=>worker.handleQueueSyncFiles({id:source.id});
  assert.equal(await scan(),JobStatus.Success);
  assert.equal(rows.length,1);
  assert.equal(jobs.length,1);
  const asset=rows[0];
  const options=external.microConfig({image:{thumbnail:{effort:'medium'}}}).image.thumbnail;
  const thumb=join(root,'thumb.webp');
  const bitmap=await codec.decodeImage(asset.originalPath,{profile:'srgb',strict:true,size:1440});
  try {
    asset.thumbhash=await codec.generateThumbhash(bitmap,{edits:[]});
    await codec.generateThumbnail(bitmap,{...options,edits:[],progressive:false,decodingTier:THUMBNAIL_DECODING_TIER},thumb);
  } finally { bitmap.close(); }
  const {width,height}=await codec.getImageMetadata(thumb);
  assert.equal(Math.max(width,height),96);
  assert.ok(asset.thumbhash.length>0);
  assert.deepEqual(await readFile(file),original);
  const away=join(root,'offline');
  await rename(folder,away);
  assert.equal(await external.reconnect(data,source),false);
  await scan();
  assert.equal((await external.availability(data,rows))[0].offline,true);
  assert.equal(await external.previewFallback({assetRepository:{getForThumbnail:async()=>({path:thumb})}},
    data,asset.id,asset.originalPath,undefined,'preview',false),thumb);
  await rename(away,folder);
  assert.equal(await external.reconnect(data,source),true);
  await scan();
  assert.equal(rows.length,1);
  assert.equal(jobs.length,1);
  assert.equal((await external.availability(data,rows))[0].offline,false);
  console.log({width,height,bytes:(await stat(thumb)).size,thumbhashBytes:asset.thumbhash.length,scans:3,imports:rows.length,jobs:jobs.length});
} finally {
  await rm(root,{recursive:true,force:true,maxRetries:3});
}
