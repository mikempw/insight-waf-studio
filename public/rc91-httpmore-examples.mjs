// Additional services and option combinations used for the blind forecast.
import {httpoptionsExamples} from './rc91-httpoptions-examples.mjs';
export function httpmoreExamples(){
 const rows=[],options=httpoptionsExamples();
 for(const group of ['http','https']){
  const insert=options.find(r=>r.id===group+'-insert-xforwarded-for-enabled').text;
  function add(key,settings,fix=null,edit=s=>s){
   const text=edit(insert.replace('insert-xforwarded-for enabled',settings))
    .replaceAll('stick91_','stick91_shop_').replaceAll('192.0.2.81','192.0.2.161')
    .replaceAll('192.0.2.82','192.0.2.162').replace('198.51.100.99','198.51.100.149');
   rows.push(Object.freeze({id:group+'-'+key,key,text,group,fix:fix&&group+'-'+fix,label:settings}));
  }
  for(const req of ['sustain','rechunk'])for(const res of ['rechunk','sustain','unchunk']){
   const name=req+'-'+res, settings='request-chunking '+req+' response-chunking '+res;
   add(name,settings);
   add(name+'-disabled','insert-xforwarded-for disabled accept-xff disabled '+settings);
  }
  for(const mode of ['all','none','nodes','matching']){
   add(mode,'redirect-rewrite '+mode+' proxy-type reverse insert-xforwarded-for enabled');
  }
  add('reversed','response-chunking unchunk request-chunking sustain');
  add('transforms','oneconnect-transformations disabled redirect-rewrite none');
  add('request-unchunk','request-chunking unchunk response-chunking sustain','sustain-sustain');
  add('response-selective','request-chunking sustain response-chunking selective','sustain-rechunk');
  add('badmode','redirect-rewrite invalid proxy-type reverse insert-xforwarded-for enabled','matching');
  add('badinsert','insert-xforwarded-for invalid accept-xff disabled request-chunking sustain response-chunking unchunk','sustain-unchunk-disabled');
  add('insert','insert-xforwarded-for enabled');
  add('both','insert-xforwarded-for enabled','insert',s=>s.replace('/Common/tcp { }','/Common/tcp { } /Common/http { }'));
 }
 return Object.freeze(rows);
}
