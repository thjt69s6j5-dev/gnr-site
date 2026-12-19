/* Small document-store client for this site's /api (same shape as the calls the page makes). */
function makeDb(){
  const cache=new Map(),colDone=new Map(),subs=new Set();let ver=-1,busy=false;
  const colOf=p=>p.split('/').slice(0,-1).join('/');
  const clone=v=>v==null?v:JSON.parse(JSON.stringify(v));
  const snapDoc=p=>{const v=cache.get(p);return {id:p.split('/').pop(),exists:v!=null,data:()=>clone(v),metadata:{fromCache:false,hasPendingWrites:false}}};
  const match=(col,where)=>[...cache.keys()].filter(p=>colOf(p)===col&&where.every(([f,v])=>cache.get(p)?.[f]===v)).sort().map(snapDoc);
  const emit=s=>{try{s.next(s.path?snapDoc(s.path):(d=>({docs:d,size:d.length,empty:!d.length,docChanges:()=>[],metadata:{fromCache:false}}))(match(s.col,s.where)))}catch(e){console.error(e)}};
  const emitAll=()=>subs.forEach(s=>s.ready&&emit(s));
  async function post(u,b){const r=await fetch(u,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b),credentials:'same-origin'});
    if(!r.ok){const t=await r.json().catch(()=>({}));throw {code:r.status===403?'invalid_argument':t.error==='missing'?'invalid_argument':'unavailable',message:t.error||r.statusText}}return r.json()}
  function absorb(specs,res){specs.forEach((q,i)=>{const r=res[i];if(!r||r.error)return;
    if(q.path){r.data==null?cache.delete(q.path):cache.set(q.path,r.data)}
    else{const keep=new Set(r.docs.map(d=>d.path));for(const p of [...cache.keys()])if(colOf(p)===q.col&&q.where.every(([f,v])=>cache.get(p)?.[f]===v)&&!keep.has(p))cache.delete(p);r.docs.forEach(d=>cache.set(d.path,d.data))}})}
  async function refresh(only){
    const list=only?[only]:[...subs];if(!list.length)return;
    const specs=list.map(s=>s.path?{path:s.path}:{col:s.col,where:s.where});
    const j=await post('/api/q',{q:specs});absorb(specs,j.r);ver=j.v;list.forEach(s=>s.ready=true);emitAll();
  }
  async function poll(){if(busy||document.hidden)return;busy=true;try{const r=await fetch('/api/v',{cache:'no-store'});if(r.ok){const {v}=await r.json();if(v!==ver)await refresh()}}catch(e){}busy=false}
  setInterval(poll,3000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)poll()});
  function listen(s,next,err){s.next=next;s.err=err;subs.add(s);refresh(s).catch(e=>err&&err(e));return()=>subs.delete(s)}
  async function write(ops,local){
    const backup=new Map();ops.forEach(o=>o.path&&backup.set(o.path,clone(cache.get(o.path))));
    local();emitAll();
    try{const j=await post('/api/w',{ops});ver=-1;poll();return j}
    catch(e){backup.forEach((v,p)=>v==null?cache.delete(p):cache.set(p,v));emitAll();throw e}
  }
  function merge(a,b){for(const k in b){const v=b[k];if(v&&typeof v==='object'&&!Array.isArray(v)&&a[k]&&typeof a[k]==='object'&&!Array.isArray(a[k]))merge(a[k],v);else a[k]=clone(v)}return a}
  function doc(path){return {id:path.split('/').pop(),path,
    get:async()=>{await refresh({path});return snapDoc(path)},
    set:d=>write([{op:'set',path,data:d}],()=>cache.set(path,clone(d))),
    update:d=>write([{op:'update',path,data:d}],()=>{const c=cache.get(path);if(c)cache.set(path,merge(clone(c),d))}),
    delete:()=>write([{op:'delete',path}],()=>cache.delete(path)),
    onSnapshot:(n,e)=>listen({path},n,e)}}
  function query(col,where){return {
    where:(f,op,v)=>query(col,where.concat([[f,v]])),
    get:async()=>{const s={col,where};await refresh(s);return {docs:match(col,where),size:match(col,where).length,empty:!match(col,where).length,metadata:{fromCache:false}}},
    onSnapshot:(n,e)=>listen({col,where},n,e),
    doc:id=>doc(col+'/'+(id||Math.random().toString(36).slice(2))),
    add:async d=>{const j=await post('/api/w',{ops:[{op:'add',col,data:d}]});const p=j.r[0].path;cache.set(p,clone(d));emitAll();ver=-1;poll();return doc(p)}}}
  return {doc,collection:c=>query(c,[])};
}
