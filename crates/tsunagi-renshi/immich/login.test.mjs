import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHmac, createDecipheriv } from 'node:crypto';
import { Login } from './login.mjs';
import { createServer } from 'node:http';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const key = randomBytes(32);
const profile = randomBytes(32).toString('hex');
const state = () => new Login(key, profile, '22111');
const hmac = input => createHmac('sha256', key).update(input).digest();

function issue(kind, age = 0, port = '22111') {
  const nonce = randomBytes(32).toString('hex');
  const at = Date.now() - age;
  const message = ['renshi.v1',profile,port,kind,at,nonce].join('\n');
  const proof = hmac(message).toString('hex');
  const open = ({sealed}) => {
    const bytes = Buffer.from(sealed, 'hex');
    const decipher = createDecipheriv('aes-256-gcm', hmac('reply\n' + message),bytes.subarray(0,12));
    decipher.setAuthTag(bytes.subarray(-16));
    return Buffer.concat([decipher.update(bytes.subarray(12,-16)),decipher.final()]).toString();
  };
  return {body:{kind, nonce, at, proof},open};
}

function store() {
  const users = [];
  return {
    users,
    userRepository:{
      async getByOAuthId(id){return users.find(user=>user.oauthId===id)},
      async getByEmail(email){return users.find(user=>user.email===email)},
      async create(user){users.push({...user,id:'test',status:'active'});return users.at(-1)},
    },
    clusterGroupRepository:{async create(){return {id:'test'}}},
    eventRepository:{async emit(event){assert.equal(event,'UserCreate')}},
    async createLoginResponse(user, details){
      assert.equal(user.isAdmin,false);
      return {accessToken:details.deviceOS + randomBytes(32).toString('hex')};
    }
  };
}

test('provisions only one non-admin profile and uses separate single-use desktop and phone logins', async ()=>{
  const login=state(), service=store();
  const phone=issue('phone'), web=issue('desktop');
  const token=phone.open(await login.request(service,phone.body));
  const ticket=web.open(await login.request(service,web.body));
  const browser=await login.redeem(service,ticket);
  assert.notEqual(browser.accessToken,token);
  assert.equal(service.users.length,1);
  assert.equal(service.users[0].isAdmin,false);
  assert.equal(service.users[0].password,null);
  await assert.rejects(login.redeem(service,ticket));
  await assert.rejects(login.request(service,phone.body));
});

test('rejects stale, mismatched and unsigned commands before any account exists',async()=>{
  const service=store(),login=state();
  const signed=issue('phone').body;
  for(const body of [null,{},issue('phone',90000).body,{...signed,kind:'desktop'},{...signed,proof:'a'.repeat(64)},issue('admin').body]){
    await assert.rejects(login.request(service,body));
  }
  assert.equal(service.users.length,0);
  await login.request(service,signed);
  service.users[0].isAdmin=true;
  await assert.rejects(login.request(service,issue('phone').body));
  service.users[0].isAdmin=false;
  service.users[0].status='removing';
  await assert.rejects(login.request(service,issue('phone').body));
});

test('will not take over a password account with the reserved email',async()=>{
  const service=store();
  service.userRepository.getByEmail=async()=>({id:'existing'});
  await assert.rejects(state().request(service,issue('phone').body));
  assert.equal(service.users.length,0);
});

test('demo seed uploads exactly two local images through the API and logs out',async t=>{
  const folder=await mkdtemp(join(tmpdir(),'renshi-seed-'));
  t.after(()=>rm(folder,{recursive:true,force:true}));
  const calls=[];
  const server=createServer(async(req,res)=>{
    calls.push(req.url);
    assert.match(req.headers.authorization,/^Bearer Demo/);
    let data='';
    for await(const part of req)data+=part;
    if(req.url==='/api/assets') {
      assert.match(data,/name="assetData"/);
      assert.match(data,/name="fileCreatedAt"/);
    }
    res.end(JSON.stringify({id:'asset'}));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>server.close());
  const port=String(server.address().port);
  const login=new Login(key,profile,port,folder);
  const service=store();
  await writeFile(join(folder,'a.jpg'),'one');
  await assert.rejects(login.request(service,issue('demo',0,port).body));
  assert.equal(calls.length,0);
  await writeFile(join(folder,'b.png'),'two');
  const command=issue('demo',0,port);
  assert.equal(command.open(await login.request(service,command.body)),'uploaded');
  assert.deepEqual(calls,['/api/assets','/api/assets','/api/auth/logout']);
});
