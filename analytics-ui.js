/* APP HUB analytics consent UI — shared by APP HUB apps.
   Nothing is sent and no anonymous ID is created before consent.
   Declining / turning off deletes the anonymous ID (SDK setConsent(false)).
   Only allowlisted feature names are tracked; never input values or content. */
(function(){
'use strict';
var cfg=window.APPHUB_ANALYTICS_CONFIG||{};
if(!window.AppHubAnalytics||!cfg.appId)return;
try{AppHubAnalytics.init({appId:cfg.appId,appVersion:cfg.appVersion,
 supabaseUrl:'https://jbpproulzbhuiqzgelhq.supabase.co',
 publishableKey:'sb_publishable_oUbgLf3GA7dLZQFW2jQRaw_XcMmp8JK'});}catch(e){return;}
var style=document.createElement('style');
style.textContent='#ahBanner,#ahPanel{position:fixed;left:12px;right:12px;bottom:12px;z-index:99999;background:#111827;color:#f9fafb;border:1px solid #374151;border-radius:14px;padding:14px;font:14px/1.45 system-ui,sans-serif;box-shadow:0 8px 30px rgba(0,0,0,.35)}'
+'#ahBanner p,#ahPanel p{margin:0 0 10px}#ahBanner button,#ahPanel button{border:0;border-radius:9px;padding:9px 16px;margin-right:8px;font-weight:600;cursor:pointer}'
+'.ahAllow{background:#22c55e;color:#052e16}.ahNo{background:#374151;color:#f9fafb}'
+'#ahPrivacyBtn{position:fixed;right:10px;bottom:78px;z-index:99998;background:rgba(17,24,39,.88);color:#f9fafb;border:1px solid #4b5563;border-radius:999px;padding:6px 12px;font:12px system-ui,sans-serif;cursor:pointer}';
document.head.appendChild(style);
function el(id){return document.getElementById(id)}
function hide(id){var n=el(id);if(n)n.remove()}
function showBanner(){
 hide('ahBanner');hide('ahPanel');
 var d=document.createElement('div');d.id='ahBanner';d.setAttribute('role','dialog');d.setAttribute('aria-label','Anonymous usage counting consent');
 d.innerHTML='<p><strong>Allow anonymous usage counting?</strong> APP HUB counts app opens and feature taps only — no name, email, amounts, documents, messages or personal data. Nothing is sent unless you allow. Turn it off anytime with the Privacy button.</p>'
 +'<button class="ahAllow" id="ahAllowBtn">Allow</button><button class="ahNo" id="ahDeclineBtn">No thanks</button>';
 document.body.appendChild(d);
 el('ahAllowBtn').onclick=function(){AppHubAnalytics.setConsent(true);hide('ahBanner')};
 el('ahDeclineBtn').onclick=function(){AppHubAnalytics.setConsent(false);hide('ahBanner')};
}
function showPanel(){
 hide('ahPanel');hide('ahBanner');
 var on=AppHubAnalytics.hasConsent();
 var d=document.createElement('div');d.id='ahPanel';d.setAttribute('role','dialog');d.setAttribute('aria-label','Privacy and analytics settings');
 d.innerHTML='<p><strong>Privacy — anonymous usage counting is '+(on?'ON':'OFF')+'.</strong> '
 +(on?'Only app opens and allowlisted feature taps are counted, with a random anonymous ID. Turning off deletes that ID from this device.':'Nothing is sent and no anonymous ID exists on this device.')
 +' Your app data stays on your device / your account as before.</p>'
 +(on?'<button class="ahNo" id="ahOffBtn">Turn off &amp; delete ID</button>':'<button class="ahAllow" id="ahOnBtn">Allow counting</button>')
 +'<button class="ahNo" id="ahCloseBtn">Close</button>';
 document.body.appendChild(d);
 el('ahCloseBtn').onclick=function(){hide('ahPanel')};
 var onBtn=el('ahOnBtn'),offBtn=el('ahOffBtn');
 if(onBtn)onBtn.onclick=function(){AppHubAnalytics.setConsent(true);hide('ahPanel')};
 if(offBtn)offBtn.onclick=function(){AppHubAnalytics.setConsent(false);hide('ahPanel')};
}
var btn=document.createElement('button');btn.id='ahPrivacyBtn';btn.type='button';btn.textContent='Privacy';
btn.setAttribute('aria-label','Privacy and analytics settings');btn.onclick=showPanel;
document.body.appendChild(btn);
if(AppHubAnalytics.needsConsentChoice())showBanner();
/* Allowlisted feature_use only, from fixed ID/nav/tool maps in config.
   Never reads input values, text content, documents or messages. */
document.addEventListener('click',function(e){
 try{
  if(!AppHubAnalytics.hasConsent())return;
  var t=e.target;
  if(cfg.downloadId&&t.closest&&t.closest('#'+cfg.downloadId)){AppHubAnalytics.trackDownloadClick(cfg.appId);return;}
  var node=t.closest?t.closest('[id]'):null;
  while(node){
    if(cfg.features&&cfg.features[node.id]){AppHubAnalytics.track('feature_use',{feature:cfg.features[node.id]});return;}
    node=node.parentElement&&node.parentElement.closest?node.parentElement.closest('[id]'):null;
  }
  var nav=t.closest?t.closest('[data-nav],[data-view],[data-tool]'):null;
  if(nav){
    var key=nav.getAttribute('data-nav')||nav.getAttribute('data-view')||nav.getAttribute('data-tool');
    var f=cfg.navFeatures&&cfg.navFeatures[key];
    if(f)AppHubAnalytics.track('feature_use',{feature:f});
  }
 }catch(err){}
},true);
})();
