/** Cryptographic RP fixture: standard JSON, real RS256 signatures and JWKS. */
export async function oidcFixture(issuer: string, clientID: string, nonce: string, overrides: Record<string,unknown> = {}) {
 const pair = await crypto.subtle.generateKey({name:"RSASSA-PKCS1-v1_5",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},true,["sign","verify"]);
 const encode = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=/g,"");
 const json = (value: unknown) => encode(new TextEncoder().encode(JSON.stringify(value)));
 const body = json({alg:"RS256",typ:"JWT",kid:"test"}) + "." + json({iss:issuer,aud:[clientID],sub:"u1",exp:Math.floor(Date.now()/1000)+900,iat:Math.floor(Date.now()/1000),nonce,...overrides});
 const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5",pair.privateKey,new TextEncoder().encode(body));
 const idToken = body + "." + encode(new Uint8Array(signature));
 const jwk = {...await crypto.subtle.exportKey("jwk",pair.publicKey),kid:"test",alg:"RS256",use:"sig"};
 const tokens = {access_token:"at",refresh_token:"rt",token_type:"Bearer",expires_in:900,id_token:idToken};
 const calls: {url:string;init?:RequestInit}[] = [];
 const fetcher = async (url: string | URL | Request, init?: RequestInit) => {
  const target = String(url); calls.push({url:target,init});
  if (target.endsWith("/.well-known/openid-configuration")) return new Response(JSON.stringify({issuer,jwks_uri:issuer+"/oauth2/jwks"}),{status:200});
  if (target.endsWith("/oauth2/jwks")) return new Response(JSON.stringify({keys:[jwk]}),{status:200});
  if (target.endsWith("/oauth2/token")) return new Response(JSON.stringify(tokens),{status:200});
  throw new Error("Unexpected fixture request: " + target);
 };
 return {idToken,tokens,calls,fetcher};
}
