import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm, symlink, realpath, readdir, rename, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { folders, requestMove, prepareStorage } from './storage.mjs';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'renshi storage '));
  t.after(() => rm(root, {recursive:true, force:true}));
  const data = join(root, 'private', 'profile');
  const media = join(data, 'library');
  const dest = join(root, 'Мои фото');
  const next = join(root, 'Next');
  const photo = join('upload', 'nested', 'photo.jpg');
  await mkdir(join(media, 'upload', 'nested'), {recursive:true});
  await mkdir(dest);
  await mkdir(next);
  await writeFile(join(media, photo), 'original');
  await writeFile(join(data, 'library.id'), 'identity');
  return {root, data, media, dest, next, photo};
}

test('moving media twice keeps the Immich path and accepts new writes at the selected location', async t => {
  const {data,media,dest,next,photo} = await fixture(t);
  for (const target of [dest,next]) {
    assert.equal(await requestMove(data,'media',async () => target), 'moving');
    assert.equal(await prepareStorage(data),'moved');
    assert.equal((await folders(data)).media, await realpath(target));
    assert.equal(await readFile(join(media,photo),'utf8'),'original');
  }
  assert.deepEqual(await readdir(dest),[]);
  await writeFile(join(media,'new.jpg'),'new');
  assert.equal(await readFile(join(next,'new.jpg'),'utf8'),'new');
});

test('moving a profile preserves detached media, identity and the logical profile path', async t => {
  const {data,dest,next,media,photo} = await fixture(t);
  await requestMove(data,'media',async () => dest);
  await prepareStorage(data);
  await requestMove(data,'config',async () => next);
  assert.equal(await prepareStorage(data),'moved');
  assert.deepEqual(await folders(data), {config:await realpath(next),media:await realpath(dest)});
  assert.equal(await readFile(join(data,'library.id'),'utf8'),'identity');
  assert.equal(await readFile(join(media,photo),'utf8'),'original');
});

test('cancellation, overlap, occupied folders and a raced destination never replace files', async t => {
  const {data,media,dest,photo} = await fixture(t);
  assert.equal(await requestMove(data,'media',async () => null),'cancelled');
  await assert.rejects(requestMove(data,'other',async () => dest));
  await assert.rejects(access(data+'.move'));
  await mkdir(join(media,'empty'));
  await assert.rejects(requestMove(data,'media',async () => join(media,'empty')));
  await requestMove(data,'media',async () => dest);
  await assert.rejects(requestMove(data,'config',async () => dest));
  await writeFile(join(dest,'mine'),'mine');
  assert.equal(await prepareStorage(data),'failed');
  assert.equal(await readFile(join(dest,'mine'),'utf8'),'mine');
  assert.equal(await readFile(join(media,photo),'utf8'),'original');
  await assert.rejects(requestMove(data,'media',async () => dest));
});

test('unexpected links are never traversed, interrupted switching restores the previous tree',async t=>{
  const {data,media,dest,next,photo} = await fixture(t);
  await symlink(next,join(media,'outside'),'junction');
  await requestMove(data,'media',async () => dest);
  assert.equal(await prepareStorage(data),'failed');
  await rename(media,media+'.renshi-previous');
  await prepareStorage(data);
  assert.equal(await readFile(join(media,photo),'utf8'),'original');
});

test('moving the profile also moves its default nested media and repeated startup is stable',async t=>{
  const {data,dest,photo} = await fixture(t);
  await requestMove(data,'config',async () => dest);
  assert.equal(await prepareStorage(data),'moved');
  await prepareStorage(data);
  assert.equal(await readFile(join(dest,'library',photo),'utf8'),'original');
  assert.equal(await readFile(join(data,'library.id'),'utf8'),'identity');
});

test('a disconnected destination never initializes a fresh library under the old path',async t=>{
  const {data,media,dest,photo} = await fixture(t);
  await requestMove(data,'media',async () => dest);
  assert.equal(await prepareStorage(data),'moved');
  await rename(dest,dest+'.offline');
  await assert.rejects(prepareStorage(data));
  await rename(dest+'.offline',dest);
  assert.equal(await prepareStorage(data),'ready');
  assert.equal(await readFile(join(media,photo),'utf8'),'original');
});

test('a stale request cannot relocate another source and an interrupted copy is never replayed',async t=>{
  const {data,media,dest,photo} = await fixture(t);
  await writeFile(data+'.move',JSON.stringify({kind:'media',source:data,target:dest}));
  assert.equal(await prepareStorage(data),'failed');
  await requestMove(data,'media',async () => dest);
  await rename(data+'.move',data+'.moving');
  assert.equal(await prepareStorage(data),'interrupted');
  assert.equal(await prepareStorage(data),'ready');
  assert.deepEqual(await readdir(dest),[]);
  assert.equal(await readFile(join(media,photo),'utf8'),'original');
});
