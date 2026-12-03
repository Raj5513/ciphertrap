(function(){var ks=[],last=0;
document.addEventListener('keydown',function(){var n=performance.now();if(last){var d=Math.round(n-last);if(d<5000)ks.push(d)}last=n},true);
function canvas(){try{var c=document.createElement('canvas'),x=c.getContext('2d');x.font='14px Arial';x.fillText('nx-fp',2,12);return c.toDataURL().slice(-24)}catch(e){return''}}
function send(){var b=JSON.stringify({screen:screen.width+'x'+screen.height+'@'+devicePixelRatio,tz:(Intl.DateTimeFormat().resolvedOptions().timeZone||'')+' UTC'+(-new Date().getTimezoneOffset()/60),lang:navigator.language,platform:navigator.platform,cores:navigator.hardwareConcurrency,mem:navigator.deviceMemory,touch:navigator.maxTouchPoints,canvas:canvas(),ks:ks.splice(0)});
fetch('/api/v1/telemetry',{method:'POST',headers:{'Content-Type':'application/json'},body:b,keepalive:true}).catch(function(){})}
setTimeout(send,700);setInterval(send,6000);addEventListener('beforeunload',send)})();
