// A reproducible overlay on the compiled Immich controller. Fail closed if its contract changed.
import { readFileSync, writeFileSync, copyFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { applyLibraries } from './libraries.mjs';

if (!process.argv[2]) throw Error('Expected the Windows Renshi bundle path');
const dist = resolve(process.argv[2], 'server', 'dist');
const target = join(dist, 'controllers', 'auth.controller.js');
const service = readFileSync(join(dist, 'services', 'base.service.js'), 'utf8');
let source = readFileSync(target, 'utf8');
const anchor = 'AuthController = __decorate([';
const marker = "import { install as installRenshi } from './renshi-login.mjs';";
if (source.split(anchor).length !== 2 ||
    !['clusterGroupRepository.create(', 'userRepository.create(', 'async createLoginResponse('].every(s => service.includes(s)) ||
    !['Get,', 'Post,', 'Req,', 'Res ', 'Authenticated', 'respondWithCookie', 'ImmichCookie', 'AuthType'].every(s => source.includes(s))) {
  throw Error('The Immich login integration needs review for this ref');
}
copyFileSync(new URL('./login.mjs', import.meta.url), join(dist, 'controllers', 'renshi-login.mjs'));
copyFileSync(new URL('./storage.mjs', import.meta.url), join(dist, 'controllers', 'storage.mjs'));
copyFileSync(new URL('./sources.mjs', import.meta.url), join(dist, 'controllers', 'sources.mjs'));
applyLibraries(dist);
if (!source.includes(marker)) {
  source = source.replace(anchor, marker + '\ninstallRenshi(AuthController, {Get, Post, Req, Res, Authenticated, respondWithCookie, ImmichCookie, AuthType});\n' + anchor);
  writeFileSync(target, source);
}
