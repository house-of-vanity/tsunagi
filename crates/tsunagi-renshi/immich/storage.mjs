import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import {
  copyFile, link, lstat, mkdir, open, opendir, readFile, readdir, realpath, rename,
  rmdir, statfs, symlink, unlink, utimes, writeFile,
} from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { promisify } from 'node:util';
import { listSources } from './sources.mjs';

const check = ok => { if (!ok) throw Error('Unsafe storage location'); };
const inspect = path => lstat(path).catch(e => { if (e.code !== 'ENOENT') throw e; });
const slot = (data,kind) => kind === 'media' ? join(data,'library') : data;
const contains = (base,path) => {
  const part = relative(base,path);
  return part !== '..' && !part.startsWith('..'+sep) && !isAbsolute(part);
};

export async function folders(data) {
  return {config:await realpath(data), media:await realpath(slot(data,'media'))};
}

// Arguments are never interpolated into PowerShell. The browser only requests
// a picker. The actual destination and final approval come from Windows.
const dialog = [
  '$ErrorActionPreference="Stop"',
  'Add-Type -AssemblyName System.Windows.Forms',
  '[System.Windows.Forms.Application]::EnableVisualStyles()',
  '$owner = New-Object System.Windows.Forms.Form',
  '$owner.TopMost = $true',
  '$owner.ShowInTaskbar = $false',
  '$owner.Opacity = 0',
  '$owner.Show()',
  '$picker = New-Object System.Windows.Forms.FolderBrowserDialog',
  '$picker.Description = if ($env:RENSHI_EXTERNAL) { "Choose a photo folder to index in place" } else { "Choose an empty private folder for " + $env:RENSHI_LABEL }',
  'if ($picker.ShowDialog($owner) -ne "OK") {exit 0}',
  '$prompt = "Move " + $env:RENSHI_LABEL + "?\n\nFrom\n" + $env:RENSHI_SOURCE + "\n\nTo\n" + $picker.SelectedPath + "\n\nRenshi will pause sync, verify the copy and remove the old files. Use a private folder."',
  'if ($env:RENSHI_EXTERNAL) { $prompt = "Index this external folder?\n\n" + $picker.SelectedPath + "\n\nRenshi creates a .renshi index inside this folder and keeps previews on this PC. Originals stay in place." }',
  'if ([System.Windows.Forms.MessageBox]::Show($owner,$prompt,"Tsunagi - Renshi","YesNo","Warning","Button2") -eq "Yes") {',
  '  [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
  '  [Console]::Write($picker.SelectedPath)',
  '}',
].join('\n');

async function choose(kind,source,detached) {
  const root = process.env.SystemRoot;
  const label = kind === 'media' ? 'the photo and video library' :
    'the private profile including its keys' + (detached ? ' (separate media stays in place)' : ' and media');
  const env = {RENSHI_SOURCE:source,RENSHI_LABEL:label};
  if (kind === 'external') env.RENSHI_EXTERNAL = '1';
  for (const k of ['SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','PATH']) {
    if (process.env[k]) env[k] = process.env[k];
  }
  const {stdout} = await promisify(execFile)(
    join(root,'System32','WindowsPowerShell','v1.0','powershell.exe'),
    ['-NoProfile','-NonInteractive','-STA','-EncodedCommand',Buffer.from(dialog,'utf16le').toString('base64')],
    {env, windowsHide:true, timeout:300000, maxBuffer:65536},
  );
  return stdout || null;
}

export function chooseExternal() {
  return choose('external','',false);
}

async function validate(data,kind,source,target) {
  check(kind === 'media' || kind === 'config');
  check(isAbsolute(target) && (process.platform !== 'win32' || /^[a-z]:\\/i.test(target)));
  check((await lstat(target)).isDirectory() && (await readdir(target)).length === 0);
  const dest = await realpath(target);
  const current = await folders(data);
  check(current[kind] === source && relative(dest,target) === '');
  const external = await listSources(data);
  for (const dir of [await realpath(dirname(data)), current.config, current.media, ...external.map(s=>s.path)]) {
    check(!contains(dir,dest) && !contains(dest,dir));
  }
}

export async function requestMove(data,kind,pick = choose) {
  check(kind === 'media' || kind === 'config');
  check(!await inspect(data+'.move'));
  const source = (await folders(data))[kind];
  const target = await pick(kind,source,(await lstat(slot(data,'media'))).isSymbolicLink());
  if (!target) return 'cancelled';
  await validate(data,kind,source,target);
  // Publish a complete, exclusive request beside the profile, never inside it.
  const tmp = data+'.'+randomUUID()+'.tmp';
  await writeFile(tmp,JSON.stringify({kind,source,target}),{flag:'wx',mode:0o600,flush:true});
  try { await link(tmp,data+'.move'); } finally { await unlink(tmp); }
  return 'moving';
}

async function digest(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

async function inventory(source,kind) {
  const entries = [];
  let size = 0;
  async function visit(dir) {
    for await (const entry of await opendir(join(source,dir))) {
      const name = join(dir,entry.name);
      const path = join(source,name);
      const info = await lstat(path);
      if (info.isSymbolicLink()) {
        // The only link we reproduce is an already detached media library.
        check(kind === 'config' && name === 'library');
        entries.push({name,link:await realpath(path)});
      } else if (info.isDirectory()) {
        entries.push({name,dir:true});
        await visit(name);
      } else {
        check(info.isFile());
        size += info.size;
        entries.push({name,info});
      }
    }
  }
  await visit('');
  return {entries,size};
}

async function relocate(data,{kind,source,target}) {
  await validate(data,kind,source,target);
  const logical = slot(data,kind);
  const previous = logical+'.renshi-previous';
  const detached = (await lstat(logical)).isSymbolicLink();
  check(!await inspect(previous));
  const {entries,size} = await inventory(source,kind);
  const disk = await statfs(target);
  check(disk.bavail * disk.bsize >= size);
  for (const item of entries) {
    const from = join(source,item.name);
    const to = join(target,item.name);
    if (item.dir) await mkdir(to);
    else if (item.link) await symlink(item.link,to,'junction');
    else {
      await copyFile(from,to,constants.COPYFILE_EXCL);
      const file = await open(to,'r+');
      try { await file.sync(); } finally { await file.close(); }
      check(await digest(from) === await digest(to));
      await utimes(to,item.info.atime,item.info.mtime);
    }
  }

  // Keep the database, queue and signed library identity on stable paths.
  // Never remove the original until the verified tree is reachable.
  check(await realpath(logical) === source && relative(await realpath(target),target) === '');
  await rename(logical,previous);
  try {
    await symlink(target,logical,'junction');
  } catch (error) {
    await rename(previous,logical);
    throw error;
  }
  const old = detached ? source : previous;
  try {
    check(relative(await realpath(logical),target) === '');
    if (detached) await unlink(previous);
    // Never recursively delete a user-selected directory. Only remove the
    // entries copied above, leaving changed or newly created files alone.
    for (const item of entries.reverse()) {
      const path = join(old,item.name);
      if (item.dir) await rmdir(path);
      else {
        const info = await lstat(path);
        if (item.link) check(info.isSymbolicLink() && await realpath(path) === item.link);
        else check(info.isFile() && info.ino === item.info.ino &&
          info.size === item.info.size && info.mtimeMs === item.info.mtimeMs);
        await unlink(path);
      }
    }
    if (!detached) await rmdir(previous);
    return 'moved';
  } catch {
    return 'retained';
  }
}

// Only run with all workers stopped, before creating any default directories.
// If Windows interrupted the two-step junction switch, restore the original.
export async function prepareStorage(data) {
  for (const path of [data,slot(data,'media')]) {
    const previous = path+'.renshi-previous';
    if (!await inspect(path) && await inspect(previous)) await rename(previous,path);
    if ((await inspect(path))?.isSymbolicLink()) await realpath(path);
  }
  const pending = data+'.move';
  const working = data+'.moving';
  if (await inspect(working)) {
    await unlink(working);
    return 'interrupted';
  }
  const info = await inspect(pending);
  if (!info) return 'ready';
  check(info.isFile() && info.size <= 65536);
  await rename(pending,working);
  try {
    return await relocate(data,JSON.parse(await readFile(working,'utf8')));
  } catch {
    // A failed rollback must never fall through to startup with a new,
    // empty profile. Recovery will retry on the next launch.
    await folders(data);
    return 'failed';
  } finally {
    await unlink(working);
  }
}
