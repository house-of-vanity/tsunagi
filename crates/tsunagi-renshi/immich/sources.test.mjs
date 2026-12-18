import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rename, readFile, readdir, writeFile, rm, symlink, stat } from 'node:fs/promises';
import { join, parse } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { attach, reconnect, listSources, scan, availability, microConfig, trimCache, visibleSources, previewFallback } from './sources.mjs';
import { requestMove } from './storage.mjs';
import { overlay } from './libraries.mjs';

test('availability has strict per-request bounds and pinned patches reject drift',async()=>{
  for (const ids of [null, ['../folder'], Array(129).fill('12345678-0000-0000-0000-111111111111')]) {
    await assert.rejects(visibleSources({},'','owner',ids));
  }
  for (const name of ['asset','asset-media','metadata','library','media']) {
    assert.throws(()=>overlay(name,'changed'),/review/);
  }
});

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(),'renshi-source-'));
  t.after(() => rm(root,{force:true,recursive:true}));
  const data = join(root,'state','profile');
  const folder = join(root,'HDD','Семья');
  await mkdir(join(data,'library'),{recursive:true});
  await mkdir(join(folder,'2012'),{recursive:true});
  await writeFile(join(folder,'2012','a.jpg'),'abc');
  const db = new Map();
  const libraries = {create:async row => {db.set(row.id,row);return row;},get:async id => db.get(id)};
  const add = (path = folder) => attach(data,path,'owner',libraries);
  return {root,folder,data,add,db};
}

test('two chosen folders are independent and the disk root stays untouched',async t=>{
  const {root,folder,add,data} = await fixture(t);
  const a = await add();
  const other = join(root,'HDD','second');
  await mkdir(other);
  const b = await add(other);
  assert.notEqual(a.id,b.id);
  assert.equal((await add()).id,a.id);
  assert.equal((await listSources(data)).length,2);
  assert.equal((await readdir(join(root,'HDD'))).includes('.renshi'),false);
  assert.equal(JSON.parse(await readFile(join(folder,'.renshi','volume.json'))).id,a.id);
  for(const path of [parse(folder).root,data,join(folder,'2012'),join(root,'HDD')]) await assert.rejects(add(path));
  const nested = join(folder,'empty');
  await mkdir(nested);
  await assert.rejects(requestMove(data,'config',async()=>nested));
  await assert.rejects(requestMove(data,'media',async()=>nested));
});

test('missing files, interrupted walks and reconnects never issue a removal',async t=>{
  const {root,folder,add,data} = await fixture(t);
  const source = await add();
  const seen = new Map();
  const imports = [];
  const sync = async batch => {
    for(const entry of batch) {
      if(seen.get(entry.path)!==entry.modified) imports.push(entry.path);
      seen.set(entry.path,entry.modified);
    }
  };
  await scan(data,source,()=>true,sync);
  const index = new DatabaseSync(join(folder,'.renshi','index.sqlite'),{readOnly:true});
  assert.equal(index.prepare('SELECT count(*) AS n FROM files').get().n,1);
  index.close();
  assert.equal(imports.length,1);
  const file=imports[0];
  const away=join(root,'away');
  await rename(folder,away);
  assert.equal(await reconnect(data,source),false);
  await assert.rejects(scan(data,source,()=>true,sync));
  assert.equal((await availability(data,[{id:'one',libraryId:source.id,originalPath:file}]))[0].offline,true);
  await mkdir(folder);
  assert.equal(await reconnect(data,source),false);
  await rm(folder,{recursive:true});
  await rename(away,folder);
  assert.equal(await reconnect(data,source),true);
  await scan(data,source,()=>true,sync);
  assert.equal(imports.length,1);
  await rename(join(folder,'2012','a.jpg'),join(folder,'2012','b.jpg'));
  await scan(data,source,()=>true,sync);
  assert.equal(seen.size,2);
  const states = await availability(data,imports.map((originalPath,id)=>({id,originalPath,libraryId:source.id})));
  assert.deepEqual(states.map(s=>s.offline),[true,false]);
  assert.equal(states[0].name,'Семья');
  assert.ok(!JSON.stringify(states).includes(root));
});

test('a different mounting location with the same marker keeps logical file paths',async t=>{
  const {root,folder,add,data}=await fixture(t);
  const source=await add();
  const moved=join(root,'remounted');
  await rename(folder,moved);
  assert.equal((await add(moved)).id,source.id);
  const [next]=await listSources(data);
  assert.equal(next.path,moved);
  assert.equal(await readFile(join(next.alias,'2012','a.jpg'),'utf8'),'abc');
  const copy=join(root,'clone');
  await mkdir(join(copy,'.renshi'),{recursive:true});
  await writeFile(join(copy,'.renshi','volume.json'),await readFile(join(moved,'.renshi','volume.json')));
  await assert.rejects(add(copy));
});

test('rejects hostile metadata, skips linked trees and leaves original bytes unchanged',async t=>{
  const {root,folder,add,data}=await fixture(t);
  await symlink(data,join(folder,'link'),'junction');
  const source=await add();
  let n=0;
  await scan(data,source,()=>true,async files=>{n+=files.length;});
  assert.equal(n,1);
  assert.equal(await readFile(join(folder,'2012','a.jpg'),'utf8'),'abc');
  await writeFile(join(folder,'.renshi','volume.json'),'{"id":"../other"}');
  await assert.rejects(add());
  assert.equal(await reconnect(data,source),false);
  const other=join(root,'other');
  await mkdir(other);
  await symlink(data,join(other,'.renshi'),'junction');
  await assert.rejects(add(other));
});

test('micro settings never mutate the shared Immich image config',()=>{
  const config={image:{thumbnail:{size:360,quality:80},preview:{size:1440}}};
  const mini=microConfig(config);
  assert.deepEqual(mini.image.thumbnail,{size:96,fit:'inside',format:'webp',quality:40});
  assert.equal(config.image.thumbnail.size,360);
  assert.equal(mini.image.preview.size,1440);
});

test('the standard web edited preference still falls back to its matching offline thumbnail',async t=>{
  const {root,folder,add,data}=await fixture(t);
  const source=await add();
  await rename(folder,join(root,'away'));
  const assetRepository={getForThumbnail:async(id,size,edited)=>{
    assert.equal(size,'thumbnail');
    assert.equal(edited,true);
    return {path:'selected.webp'};
  }};
  const path=join(source.alias,'2012','a.jpg');
  assert.equal(await previewFallback({assetRepository},data,'photo',path,undefined,'preview',true),'selected.webp');
  assert.equal(await previewFallback({},data,'photo',path,undefined,'thumbnail',true),undefined);
});

test('only old cached previews in managed storage can be evicted',async t=>{
  const {data,folder}=await fixture(t);
  const base=join(data,'library','thumbs');
  await mkdir(base);
  const paths=['old','recent','pending'].map(s=>join(base,s+'-preview.jpeg'));
  for(const path of paths) await writeFile(path,'large');
  const outside=join(folder,'2012','a.jpg');
  await trimCache(base,[...paths,outside].map((path,i)=>({path,used:i,ready:i!==2})),5);
  await assert.rejects(stat(paths[0]));
  for(const file of [...paths.slice(1),outside]) assert.ok((await stat(file)).size>0);
});
