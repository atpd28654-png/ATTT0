"use strict";
const $=id=>document.getElementById(id);
const enc=new TextEncoder();
const dec=new TextDecoder();
const SLOT_PREFIX="gzzp-name-slot-v1|";
const KEY_SALT=enc.encode("gzzp-portal-v2-salt");
const KEY_ITERS=100000;

let active=null,maskTimer,loading=false,epoch=0;
if(location.hash)history.replaceState(null,"",location.pathname+location.search);

function mask(){
 clearTimeout(maskTimer);
 $("password").textContent=active?.password?"••••••••":"未同步";
 $("reveal").hidden=!active?.password;
 $("reveal").textContent="查看";
}
function end(msg=""){
 epoch++;active=null;loading=false;
 $("viewer").close();$("detail").removeAttribute("src");
 for(const id of ["person","username","state","photos","modules","photoCount","caption","asof"])$(id).replaceChildren();
 mask();$("lookup").reset();$("submit").disabled=false;
 $("result").hidden=true;$("entry").hidden=false;$("message").textContent=msg;
}
function show(data){
 active=data;mask();
 $("person").textContent=data.name;
 $("username").textContent=data.username||"—";
 $("state").textContent=data.state;
 $("state").classList.toggle("done",data.state==="已完成");
 $("modules").textContent=data.modules.length?"已完成："+data.modules.join("、"):"";
 $("asof").textContent="同步于 "+data.updated;
 $("photoCount").textContent=data.images.length+" 张";
 const box=$("photos");box.replaceChildren();
 if(!data.images.length)box.textContent="暂无反馈图";
 for(const photo of data.images){
  const btn=document.createElement("button");
  const img=document.createElement("img");
  img.alt=photo.stage;img.src=photo.src;img.loading="lazy";
  const title=document.createElement("b"),date=document.createElement("small");
  title.textContent=photo.stage;date.textContent=photo.date+" "+photo.time;
  btn.append(img,title,date);
  btn.onclick=()=>{$("detail").src=img.src;$("caption").textContent=photo.stage;$("viewer").showModal();};
  box.append(btn);
 }
 $("entry").hidden=true;$("result").hidden=false;window.scrollTo(0,0);
}
async function slotIdFor(name){
 const buf=await crypto.subtle.digest("SHA-256",enc.encode(SLOT_PREFIX+name));
 return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("").slice(0,48);
}
async function deriveKeyFor(name){
 const base=await crypto.subtle.importKey("raw",enc.encode(name),"PBKDF2",false,["deriveKey"]);
 return crypto.subtle.deriveKey(
  {name:"PBKDF2",salt:KEY_SALT,iterations:KEY_ITERS,hash:"SHA-256"},
  base,
  {name:"AES-GCM",length:256},
  false,
  ["decrypt"]
 );
}
async function lookup(name){
 if(loading)return;
 if(!name){$("message").textContent="请输入姓名";return}
 const current=++epoch;
 $("submit").disabled=loading=true;$("message").textContent="";
 try{
  const id=await slotIdFor(name);
  if(current!==epoch)return;
  const res=await fetch("./snapshot/"+id+".bin?t="+Date.now(),{cache:"no-store",credentials:"same-origin",redirect:"error"});
  if(current!==epoch)return;
  if(res.status===404){end("未查到该姓名");return;}
  if(!res.ok)throw new Error();
  const raw=new Uint8Array(await res.arrayBuffer());
  let decoded;
  try{
   const key=await deriveKeyFor(name);
   const body=await crypto.subtle.decrypt(
    {name:"AES-GCM",iv:raw.slice(0,12),additionalData:enc.encode(id+"|"+name)},
    key,
    raw.slice(12)
   );
   decoded=JSON.parse(dec.decode(body));
  }catch{
   if(current===epoch)end("查询失败，请重试");
   return;
  }
  if(current!==epoch)return;
  if(decoded.name!==name||decoded.expires<Date.now()){end("资料已过期");return}
  show(decoded);
 }catch{if(current===epoch)$("message").textContent="网络异常，请重试";}
 finally{if(current===epoch)$("submit").disabled=loading=false}
}
$("lookup").onsubmit=e=>{e.preventDefault();lookup($("studentName").value.trim());};
$("reveal").onclick=()=>{
 if($("reveal").textContent==="隐藏"){mask();return}
 $("password").textContent=active.password;
 $("reveal").textContent="隐藏";
 maskTimer=setTimeout(mask,15000);
};
$("exit").onclick=()=>end("");
$("dismiss").onclick=()=>$("viewer").close();
$("viewer").onclose=()=>{$("detail").removeAttribute("src");};
document.addEventListener("visibilitychange",()=>{if(document.hidden)mask()});
window.addEventListener("pagehide",()=>end(""));
