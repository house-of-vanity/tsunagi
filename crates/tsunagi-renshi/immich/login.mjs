// Trusted, local-only entry points for the signed-in Tsunagi profile.
// Normal Immich login, guards, cookies, revocation and media APIs stay intact.
import { createCipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { opendir, open } from 'node:fs/promises';
import { dirname, extname, isAbsolute, join } from 'node:path';
import { folders, requestMove, chooseExternal } from './storage.mjs';
import { attach, folderStatus, listSources, visibleSources, uuid } from './sources.mjs';

const HEX_32 = /^[a-f0-9]{64}$/;
function verify(condition) {
  if (!condition) throw new Error('Rejected Renshi request');
}

export class Login {
  #key;
  #profile;
  #port;
  #demo;
  #seen = new Map();
  #tickets = new Map();
  #provision;

  constructor(key, profile, port, demo) {
    verify(key.length === 32 && HEX_32.test(profile) && /^[1-9]\d{0,4}$/.test(port));
    this.#key = key;
    this.#profile = profile;
    this.#port = port;
    this.#demo = demo;
  }

  #mac(message) {
    return createHmac('sha256', this.#key).update(message).digest();
  }

  async #user(service) {
    const oauthId = 'urn:tsunagi:profile:' + this.#profile;
    const email = this.#profile + '@profiles.renshi.invalid';
    const repository = service.userRepository;
    let user = await repository.getByOAuthId(oauthId);
    if (!user) {
      // Only a signed launch may create a non-admin library owner. Do not
      // weaken BaseService.createUser or use public administrator setup.
      verify(!await repository.getByEmail(email));
      const cluster = await service.clusterGroupRepository.create();
      user = await repository.create({
        name: 'Renshi', email, oauthId, clusterGroupId: cluster.id,
        password: null, shouldChangePassword: false, isAdmin: false,
      });
      await service.eventRepository.emit('UserCreate', user);
    }
    verify(user.email === email && user.oauthId === oauthId && user.isAdmin === false &&
      user.status === 'active' && !user.deletedAt);
    return user;
  }

  async #session(service, type) {
    this.#provision ??= this.#user(service).finally(() => { this.#provision = undefined; });
    const user = await this.#provision;
    return service.createLoginResponse(user, {
      deviceType: 'Tsunagi', deviceOS: type, clientIp: '127.0.0.1', appVersion: null, isSecure: false,
    });
  }

  // Preview only. Neither paths nor files ever come from the HTTP request.
  async #seed(service) {
    verify(this.#demo && isAbsolute(this.#demo));
    const images = [];
    const types = {'.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp'};
    for await (const entry of await opendir(this.#demo)) {
      const type = types[extname(entry.name).toLowerCase()];
      verify(images.length < 2 && entry.isFile() && type);
      images.push({name:entry.name,type});
    }
    verify(images.length === 2);
    const {accessToken} = await this.#session(service, 'Demo');
    const request = (path, body) => fetch('http://127.0.0.1:' + this.#port + '/api/' + path, {
      headers: {authorization:'Bearer ' + accessToken},
      method:'POST', redirect:'error', body, signal:AbortSignal.timeout(30000),
    });
    try {
      for (const {name,type} of images) {
        const file = await open(join(this.#demo,name),'r');
        try {
          const stats = await file.stat();
          verify(stats.isFile() && stats.size > 0 && stats.size <= 16 * 1024 * 1024);
          const bytes = Buffer.alloc(stats.size);
          verify((await file.read(bytes)).bytesRead === stats.size);
          const form = new FormData();
          form.set('fileCreatedAt',stats.birthtime.toISOString());
          form.set('fileModifiedAt',stats.mtime.toISOString());
          form.set('assetData',new Blob([bytes],{type}),name);
          const response = await request('assets',form);
          verify(response.ok && typeof (await response.json()).id === 'string');
        } finally { await file.close(); }
      }
    } finally { await request('auth/logout'); }
    return 'uploaded';
  }

  async request(service, body) {
    const { kind, at, nonce, proof } = body ?? {};
    const now = Date.now();
    verify((kind === 'desktop' || kind === 'phone' || kind === 'demo') && Number.isSafeInteger(at) &&
      Math.abs(now - at) <= 30000 && typeof nonce === 'string' && HEX_32.test(nonce) &&
      typeof proof === 'string' && HEX_32.test(proof));
    const message = ['renshi.v1', this.#profile, this.#port, kind, at, nonce].join('\n');
    verify(timingSafeEqual(Buffer.from(proof, 'hex'), this.#mac(message)));
    for (const [value, expires] of this.#seen) if (expires < now) this.#seen.delete(value);
    for (const [value, expires] of this.#tickets) if (expires < now) this.#tickets.delete(value);
    verify(!this.#seen.has(nonce) && this.#seen.size < 256);
    this.#seen.set(nonce, now + 60000);

    let credential;
    if (kind === 'phone') {
      credential = (await this.#session(service, 'Android')).accessToken;
    } else if (kind === 'demo') {
      credential = await this.#seed(service);
    } else {
      verify(this.#tickets.size < 16);
      credential = randomBytes(32).toString('hex');
      this.#tickets.set(credential, now + 30000);
    }

    // A listener that stole the port cannot forge a reply or read a token.
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.#mac('reply\n' + message), iv);
    const sealed = Buffer.concat([iv, cipher.update(credential, 'utf8'), cipher.final(), cipher.getAuthTag()]);
    return {sealed: sealed.toString('hex')};
  }

  async redeem(service, ticket) {
    verify(typeof ticket === 'string' && HEX_32.test(ticket));
    const expires = this.#tickets.get(ticket);
    this.#tickets.delete(ticket);
    verify(expires && expires > Date.now());
    return this.#session(service, 'Windows');
  }
}

function page(res) {
  const nonce = randomBytes(16).toString('hex');
  res.set('Content-Security-Policy', "default-src 'none'; script-src 'nonce-" + nonce +
    "'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
  res.set('Referrer-Policy', 'no-referrer');
  res.type('html').send('<!doctype html><meta charset="UTF-8"><title>Renshi</title><p>Opening Immich…</p>' +
    '<script nonce="' + nonce + '">(async()=>{' +
    "const ticket=location.hash.slice(1);history.replaceState(null,'',location.pathname);" +
    "try{const r=await fetch('/api/auth/renshi/redeem',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ticket})});" +
    "if(r.ok){try{sessionStorage.setItem('renshi.folders',JSON.stringify(await r.json()));}catch{}" +
    "location.replace('/photos');return;}}catch{}" +
    "document.querySelector('p').textContent='Open Immich from Tsunagi again.';" +
    '})()</script>');
}

export function install(controller, {Get, Post, Req, Res, Authenticated, respondWithCookie, ImmichCookie, AuthType}) {
  const {RENSHI_AUTH_KEY: key, RENSHI_PROFILE: profile, IMMICH_PORT: port} = process.env;
  if (!key || !HEX_32.test(key) || !HEX_32.test(profile) || process.env.IMMICH_HOST !== '127.0.0.1') return;
  const login = new Login(Buffer.from(key, 'hex'), profile, port, process.env.RENSHI_DEMO_SEED_DIR);
  const host = '127.0.0.1:' + port;
  const origin = 'http://' + host;

  const route = (method, name, path, handler, options = {public:true}) => {
    const target = controller.prototype;
    Object.defineProperty(target, name, {value: async function(req, res) {
      res.set('Cache-Control', 'no-store');
      try {
        const mobile = name === 'renshiAvailability' && !req.headers.origin &&
          /^127\.0\.0\.1:[1-9]\d{0,4}$/.test(req.headers.host) && req.headers.authorization?.startsWith('Bearer ');
        verify(req.socket.remoteAddress === '127.0.0.1' && (req.headers.host === host || mobile));
        await handler(this.service, req, res);
      } catch {
        if (!res.headersSent) res.status(403).end();
      }
    }});
    const descriptor = Object.getOwnPropertyDescriptor(target, name);
    Req()(target, name, 0);
    Res()(target, name, 1);
    Authenticated(options)(target, name, descriptor);
    method(path)(target, name, descriptor);
  };
  route(Post, 'renshiSession', 'renshi', async (service, req, res) => {
    verify(!req.headers.origin && req.is('application/json'));
    res.status(200).json(await login.request(service, req.body));
  });
  route(Get, 'renshiBrowser', 'renshi/open', async (_, req, res) => page(res));
  const folderKey = process.env.RENSHI_FOLDER_KEY;
  const media = process.env.IMMICH_MEDIA_LOCATION;
  const enabled = HEX_32.test(folderKey) && media && isAbsolute(media);
  const folderProof = token => createHmac('sha256',Buffer.from(folderKey,'hex'))
    .update(profile + '\n' + port + '\n' + token).digest();
  route(Post, 'renshiRedeem', 'renshi/redeem', async (service, req, res) => {
    verify(req.headers.origin === origin && req.is('application/json'));
    const session = await login.redeem(service, req.body?.ticket);
    respondWithCookie(res, null, {isSecure:false, values:[
      {key: ImmichCookie.AccessToken, value:session.accessToken},
      {key: ImmichCookie.AuthType, value:AuthType.Code},
      {key: ImmichCookie.IsAuthenticated, value:'true'},
    ]});
    res.status(200).json(enabled ? {proof:folderProof(session.accessToken).toString('hex')} : {});
  });
  let choosing = false;
  const generation = randomBytes(12).toString('hex');
  route(Post, 'renshiAvailability', 'renshi/availability', async (service,req,res) => {
    const owner = req.user?.user?.id;
    verify(enabled && req.is('application/json') && owner && req.user.session && !req.user.sharedLink);
    res.status(200).json(await visibleSources(service,dirname(media),owner,req.body?.ids));
  }, {permission:false});
  route(Post, 'renshiFolders', 'renshi/folders', async (service,req,res) => {
    const token = req.cookies?.[ImmichCookie.AccessToken];
    const {proof,action,kind} = req.body ?? {};
    verify(enabled && req.headers.origin === origin && req.is('application/json') &&
      typeof token === 'string' && token && typeof proof === 'string' && HEX_32.test(proof) &&
      timingSafeEqual(folderProof(token),Buffer.from(proof,'hex')));
    const data = dirname(media);
    const owner = req.user?.user?.id;
    if (action === 'status') {
      res.status(200).json({...await folders(data),sources:await folderStatus(data,owner),generation,result:process.env.RENSHI_MOVE_RESULT ?? 'ready'});
      return;
    }
    if (action === 'attach' || action === 'scan') {
      verify(!choosing && owner && req.user.session && Object.keys(req.body).length === (action==='attach'?2:3));
      const {id} = req.body;
      const user = await service.userRepository.getByOAuthId('urn:tsunagi:profile:'+profile);
      verify(user?.id===owner && !user.isAdmin && (action==='attach' || (typeof id==='string' && uuid.test(id))));
      choosing=true;
      try {
        let source;
        if (action==='attach') {
          const path=await chooseExternal();
          if (!path) { res.status(200).json({result:'cancelled'});return; }
          source=await attach(data,path,owner,service.libraryRepository);
          // The monitor schedules the first pass when it observes the new
          // junction. Avoid racing it with a duplicate upload/ML queue.
          res.status(200).json({result:'queued'});
          return;
        } else {
          source=(await listSources(data)).find(s=>s.id===id && s.ownerId===owner);
          verify(source);
        }
        const {JobName}=await import('../enum.js');
        await service.jobRepository.queue({name:JobName.LibrarySyncFilesQueueAll,data:{id:source.id}});
        res.status(200).json({result:'queued'});
      } catch {
        res.status(409).end();
      } finally { choosing=false; }
      return;
    }
    verify(action === 'move' && (kind === 'media' || kind === 'config') &&
      Object.keys(req.body).length === 3 && !choosing);
    choosing = true;
    try {
      const result = await requestMove(data,kind);
      res.status(200).json({result});
    } catch {
      res.status(409).end();
    } finally { choosing = false; }
  }, {permission:false});
}
