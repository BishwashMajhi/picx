/* APP HUB Analytics SDK v1.0 — privacy-first, first-party, $0.
   Works in web/PWA and Android WebView APKs.
   Rules enforced in code:
   - Nothing is sent and no ID is created until the user grants consent.
   - Anonymous random install ID only; no name/email/phone/device fingerprint.
   - Event/feature names are allowlisted; free-text payloads are rejected,
     so ledger amounts, documents, notes etc. can never be sent.
   - Offline queue in localStorage; flush on reconnect.
   Usage:
     AppHubAnalytics.init({appId:'bijuli-hisab', appVersion:'1.0',
       supabaseUrl:'https://jbpproulzbhuiqzgelhq.supabase.co',
       publishableKey:'sb_publishable_...'}); // publishable key is public by design; RLS protects data
     AppHubAnalytics.track('feature_use', {feature:'calculate'});
   Show your own consent UI, then call AppHubAnalytics.setConsent(true/false).
*/
(function (global) {
  'use strict';
  var EVENTS = ['first_open','app_open','session_start','feature_use','apk_download_click','consent_granted'];
  var FEATURES = ['calculate','convert','add_entry','export','backup','restore','share','search','scan','ocr','post','message','calendar','history','settings','other'];
  var cfg = null, queue = [], sessionId = null;

  function lsGet(k){ try { return global.localStorage.getItem(k); } catch(e){ return null; } }
  function lsSet(k,v){ try { global.localStorage.setItem(k,v); } catch(e){} }
  function lsDel(k){ try { global.localStorage.removeItem(k); } catch(e){} }
  function uuid(){ return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g,function(c){
    var r = Math.random()*16|0, v = c==='x' ? r : (r&0x3|0x8); return v.toString(16); }); }
  function platform(){
    var ua = (global.navigator && navigator.userAgent) || '';
    if (/; wv\)/.test(ua)) return 'android-webview';
    if (global.matchMedia && matchMedia('(display-mode: standalone)').matches) return 'pwa';
    return 'web';
  }
  function consent(){ return lsGet('ah_consent') === 'granted'; }
  function installId(){
    var id = lsGet('ah_install_id');
    if (!id){ id = uuid(); lsSet('ah_install_id', id); lsSet('ah_first_open_pending','1'); }
    return id;
  }
  function validEvent(name, props){
    if (EVENTS.indexOf(name) < 0) return false;
    if (props && props.feature && FEATURES.indexOf(props.feature) < 0) return false;
    return true;
  }
  function enqueue(name, props){
    if (!validEvent(name, props || {})) return false;
    queue.push({
      app_id: cfg.appId, event: name,
      anon_id: installId(), session_id: sessionId,
      platform: platform(), app_version: cfg.appVersion || null,
      feature: (props && props.feature) || null,
      client_ts: new Date().toISOString()
    });
    lsSet('ah_queue', JSON.stringify(queue.slice(-200)));
    flush();
    return true;
  }
  function flush(){
    if (!cfg || !queue.length || !consent()) return;
    var batch = queue.splice(0, queue.length);
    lsSet('ah_queue', '[]');
    var url = cfg.supabaseUrl + '/rest/v1/analytics_events';
    var opts = { method:'POST', keepalive:true,
      headers:{ 'apikey': cfg.publishableKey, 'Authorization':'Bearer '+cfg.publishableKey,
                'Content-Type':'application/json', 'Prefer':'return=minimal' },
      body: JSON.stringify(batch) };
    var done = function(ok){ if (!ok){ queue = batch.concat(queue).slice(-200);
      lsSet('ah_queue', JSON.stringify(queue)); } };
    if (global.fetch) fetch(url, opts).then(function(r){ done(r.ok); }).catch(function(){ done(false); });
    else done(false);
  }
  var api = {
    init: function (options) {
      cfg = options || {};
      if (!cfg.appId || !cfg.supabaseUrl || !cfg.publishableKey) throw new Error('appId, supabaseUrl, publishableKey required');
      try { queue = JSON.parse(lsGet('ah_queue') || '[]'); } catch(e){ queue = []; }
      sessionId = uuid();
      if (consent()) api._session();
      if (global.addEventListener) global.addEventListener('online', flush);
      return api;
    },
    _session: function(){
      if (lsGet('ah_first_open_pending') === '1' || !lsGet('ah_install_id')) {
        installId();
        if (lsGet('ah_first_open_pending') === '1'){ enqueue('first_open'); lsDel('ah_first_open_pending'); }
      }
      enqueue('app_open'); enqueue('session_start');
    },
    setConsent: function (granted) {
      if (granted) {
        var first = !consent();
        lsSet('ah_consent','granted');
        if (first){ enqueue('consent_granted'); api._session(); }
      } else {
        lsSet('ah_consent','denied');
        lsDel('ah_install_id'); lsDel('ah_queue'); queue = [];
      }
    },
    hasConsent: consent,
    needsConsentChoice: function(){ return lsGet('ah_consent') === null; },
    track: function (name, props) {
      if (!cfg || !consent()) return false;
      return enqueue(name, props);
    },
    /* For APP HUB page APK buttons. Counts clicks, NOT completed downloads/installs. */
    trackDownloadClick: function (appId) {
      if (!cfg || !consent()) return false;
      var keep = cfg.appId; cfg.appId = appId;
      var ok = enqueue('apk_download_click'); cfg.appId = keep; return ok;
    },
    _test: { validEvent: validEvent, EVENTS: EVENTS, FEATURES: FEATURES }
  };
  global.AppHubAnalytics = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
