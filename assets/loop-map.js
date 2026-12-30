/* LOOP portfolio map: 2023 coursework data, new browser-only map preview (2026).
   The archived dataset is normalised from the supplied project JSON.
   Web Mercator projection; only visible OpenStreetMap raster tiles are requested. */
(() => {
  'use strict';
  const root = document.getElementById('loop-map-demo');
  if (!root) return;
  const $ = id => document.getElementById(id);
  const map = $('loop-map'), tiles = $('loop-tiles'), markers = $('loop-markers');
  const search = $('loop-search'), material = $('loop-material'), list = $('loop-results-list');
  const detail = $('loop-point-detail'), count = $('loop-match-count'), tileStatus = $('loop-map-status');
  const RECORDS = [{"id":1,"name":"Tourukadun-kinakujan risteys","address":"Tourukatu 16a, 40100 Jyväskylä","lat":62.24733,"lng":25.75501,"operator":"Mustankorkea Oy","materials":["lasi","paperi","pienmetalli"]},{"id":2,"name":"Kortesuonkadun-Sopukadun risteys","address":"Sopukatu, 40720 Jyväskylä","lat":62.24435,"lng":25.73611,"operator":"Mustankorkea Oy","materials":["lasi","paperi","pienmetalli"]},{"id":3,"name":"Vellamon puisto","address":"Kortesuonkatu 37, 40700 Jyväskylä","lat":62.24344,"lng":25.72468,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":4,"name":"Alueellinen keräyspiste","address":"Kaivokatu 1, 40700 Jyväskylä","lat":62.24329,"lng":25.71166,"operator":"Suomen Keräystuote Oy","materials":["paperi"]},{"id":5,"name":"Rinki-ekopiste","address":"Kaivokatu 1, 40700 Jyväskylä","lat":62.24329,"lng":25.71166,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":6,"name":"Rinki-ekopiste","address":"Vehkakatu 5, 40700 Jyväskylä","lat":62.24304,"lng":25.70595,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":7,"name":"Lehtokadun-Vesangantien risteys","address":"Lehtokatu 17a, 40630 Jyväskylä","lat":62.240491,"lng":25.702313,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":8,"name":"Keihäsmiehenkadun-Vesangatien risteys","address":"Keihäsmiehenkatu 2c, 40630 Jyväskylä","lat":62.2333,"lng":25.7333,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":9,"name":"Erämiehenkadun-Kypärätien risteys","address":"Erämiehenkatu 3, 40630 Jyväskylä","lat":62.2445726,"lng":25.6729702,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":10,"name":"Luttoskadun-Köhniönkadun risteys","address":"Luttoskatu 16, 40640 Jyväskylä","lat":62.2368234,"lng":25.6852729,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":11,"name":"Tuulimyllyntien-Myllyjärventien risteys","address":"Tuulimyllyntie 29, 40640 Jyväskylä","lat":62.2213986,"lng":25.6933869,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":12,"name":"Mustankorkean jätekeskus","address":"Ronsuntaipaleentie 204, 40500 Jyväskylä","lat":62.2131448,"lng":25.6696733,"operator":"Mustankorkea Oy","materials":["ajoneuvoakut (lyijy)","energiajäte","kartonki","kyllästetty puu","lamput","lasi","muovi","paperi","paristot","pienmetalli","puu","puutarhajäte","sekajäte","tekstiilit","vaarallinen jäte"]},{"id":13,"name":"Huhtalammentien alku","address":"Huhtalammentie alku, P-alue, 40640 Jyväskylä","lat":62.2165866,"lng":25.6869028,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":14,"name":"Atoy autohuolto","address":"Kylmälahdentie 9, 40500 Jyväskylä","lat":62.2162394,"lng":25.7174959,"operator":"Atoy autohuolto","materials":["ajoneuvoakut (lyijy)"]},{"id":15,"name":"Rinki-ekopiste","address":"Kylmälahdentie 6, 40500 Jyväskylä","lat":62.2153537,"lng":25.7198505,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli","tekstiilit"]},{"id":16,"name":"Peltokadun-Nummipolun risteys","address":"Peltokatu 23b, 40500 Jyväskylä","lat":62.2221535,"lng":25.7091823,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":17,"name":"Kumpulantie 10, puisto","address":"Kumpulantie 10, 40600 Jyväskylä","lat":62.2239531,"lng":25.7118425,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":18,"name":"Mattilankadun pikkupuisto","address":"Mattilankatu 25b, 40600 Jyväskylä","lat":62.2337325,"lng":25.7281066,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":19,"name":"Alueellinen keräyspiste","address":"Aatami 2, 40500 Jyväskylä","lat":62.2230736,"lng":25.730281,"operator":"Suomen keräyspaperi tuottajayhteisö Oy","materials":["paperi"]},{"id":20,"name":"Rinki-ekopiste","address":"Tikka-Mikonmutka 1, 40500 Jyväskylä","lat":62.2178807,"lng":25.7369367,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":21,"name":"Sippulantie","address":"Sippulantie 26, 40520 Jyväskylä","lat":62.2003281,"lng":25.7528798,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":22,"name":"Rinki-ekopiste","address":"Ristikiventie 1, 40520 Jyväskylä","lat":62.2163975,"lng":25.7547714,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":23,"name":"Toritien-Pohjantien risteys","address":"Toritie 1a, 40520 Jyväskylä","lat":62.2205381,"lng":25.7596909,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":24,"name":"Naattiatien-Teuroontien risteys","address":"Naattiantie 26, 40520 Jyväskylä","lat":62.2060607,"lng":25.7722507,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":25,"name":"Rinki-ekopiste","address":"Naattiantie 11, 40520 Jyväskylä","lat":62.2062617,"lng":25.7723825,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":26,"name":"Isokatu","address":"Isokatu 19, 40520 Jyväskylä","lat":62.2222414,"lng":25.7915918,"operator":"Mustankorkea Oy","materials":["lasi","pienmetalli"]},{"id":27,"name":"Rinki-ekopiste","address":"Kiulu 4, 40520 Jyväskylä","lat":62.2252656,"lng":25.7889804,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":28,"name":"Riihimäentie","address":"Riihimäentie 13, 40520 Jyväskylä","lat":62.2239424,"lng":25.8052823,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":29,"name":"Jyskä","address":"Salvesenintie 29, 40420 Jyväskylä","lat":62.2364544,"lng":25.8207988,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":30,"name":"Alueellinen keräyspiste","address":"Länkeläntie 4, 40420 Jyväskylä","lat":62.230185,"lng":25.8174956,"operator":"Suomen Keräystuote Oy","materials":["paperi"]},{"id":31,"name":"Tahvosentie","address":"Tahvosentie 1, 40520 Jyväskylä","lat":62.2322422,"lng":25.8096463,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":32,"name":"Rinki-ekopiste","address":"Vaajakoskentie 67, 40400 Jyväskylä","lat":62.2434959,"lng":25.7977429,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli","tekstiilit"]},{"id":33,"name":"Kontiontie","address":"Kontiontie 1a, 40400 Jyväskylä","lat":62.2444032,"lng":25.8065201,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":34,"name":"Vaajakoskentien-Kärpänkujan risteys","address":"Kärpänkuja 1a, 40400 Jyväskylä","lat":62.2454443,"lng":25.7884656,"operator":"Mustankorkea Oy","materials":["lasi","paperi","pienmetalli"]},{"id":35,"name":"Tuohitien- Itä-Päijänteentien risteys","address":"Tuohitie 20, 40320 Jyväskylä","lat":62.251753,"lng":25.7784289,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":36,"name":"Rinki-ekopiste","address":"Polvitie 1a, 40200 Jyväskylä","lat":62.255566,"lng":25.7487822,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":37,"name":"Kolikkotie 1","address":"Kolikkotie 1, 40320 Jyväskylä","lat":62.2566012,"lng":25.7591265,"operator":"Mustankorkea Oy","materials":["lasi","paperi","pienmetalli"]},{"id":38,"name":"Paperimestarintie","address":"Paperimestatintie 1a, 40250 Jyväskylä","lat":62.2333,"lng":25.7333,"operator":"Mustankorkea Oy","materials":["lasi","paperi","pienmetalli"]},{"id":39,"name":"Alueellinen keräyspiste","address":"Verkkokatu 6, 40250 Jyväskylä","lat":62.2668327,"lng":25.7531326,"operator":"Suomen Keräystuote Oy","materials":["paperi"]},{"id":40,"name":"Rinki-ekopiste","address":"Vasarakatu 29, 40320 Jyväskylä","lat":62.2642712,"lng":25.7748888,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli","tekstiilit"]},{"id":41,"name":"Rusthalli Oy","address":"Ahjokatu 28, 40320 Jyväskylä","lat":62.2627789,"lng":25.7807881,"operator":"Rusthalli Oy","materials":["ajoneuvoakut (lyijy)"]},{"id":42,"name":"Gigantti Jyväskylä","address":"Ahjokatu 11, 40320 Jyväskylä","lat":62.2609629,"lng":25.7776377,"operator":"Gigantti Oy","materials":["lamput","sähkölaitteet"]},{"id":43,"name":"Rinki-ekopiste","address":"Ahjokatu 7, 40320 Jyväskylä","lat":62.2577098,"lng":25.7742056,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":44,"name":"Rinki-ekopiste","address":"Kangasvuorentie, 40320 Jyväskylä","lat":62.2600546,"lng":25.7822756,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":45,"name":"Rinki-ekopiste","address":"Nevakatu 1, 40340 Jyväskylä","lat":62.2707597,"lng":25.7985613,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":46,"name":"Alueellinen keräyspiste","address":"Laikuttajantie 2, 40340 Jyväskylä","lat":62.2333,"lng":25.7333,"operator":"Mustankorkea Oy","materials":["paperi"]},{"id":47,"name":"Korpitien-Hillakujan risteys","address":"Hillakuja 21, 40340 Jyväskylä","lat":62.277813,"lng":25.810985,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":48,"name":"Fincumet express","address":"Hakkutie 5, 40320 Jyväskylä","lat":62.2804986,"lng":25.784679,"operator":"Fincumet express","materials":["ajoneuvoakut (lyijy)"]},{"id":49,"name":"Stena recycling Jyväskylä","address":"Sepelintie 24, 40320 Jyväskylä","lat":62.2902198,"lng":25.7966208,"operator":"Stena Recycling","materials":["ajoneuvoakut (lyijy)","kannettavatakut","paristot"]},{"id":50,"name":"Kierrätyslaitos","address":"Sepelintie 6, 40320 Jyväskylä","lat":62.2890812,"lng":25.7975819,"operator":"Lassila & Tikanoja Oyj","materials":["ajoneuvoakut (lyijy)","paperi"]},{"id":51,"name":"Kaislikkotie","address":"Kaislikkotie 1, 40250 Jyväskylä","lat":62.2765726,"lng":25.7682566,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":52,"name":"Rantakukantie-Virtalantie risteys","address":"Rantakukantie 4, 40250 Jyväskylä","lat":62.2748215,"lng":25.7647636,"operator":"Mustankorkea Oy","materials":["lasi","paperi","pienmetalli"]},{"id":53,"name":"Palokka","address":"Saikkosentien pumppamo, 40270 Jyväskylä","lat":62.2833,"lng":25.7167,"operator":"Suomen Keräyspaperi tuottajayhteisö Oy","materials":["paperi"]},{"id":54,"name":"Mannisentien-Evakkotie risteys","address":"Evakkotie 1b, 40200 Jyväskylä","lat":62.2695873,"lng":25.7186031,"operator":"Mustankorkea Oy","materials":["kartonki","lasi","paperi","pienmetalli"]},{"id":55,"name":"Rinki-ekopiste","address":"Saarijärventie 50-52, 40270 Jyväskylä","lat":62.2875414,"lng":25.7128817,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli","tekstiilit"]},{"id":56,"name":"Rinki-ekopiste","address":"Palokanorsi 1, 40270 Jyväskylä","lat":62.2882843,"lng":25.7165051,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":57,"name":"Rinki-ekopiste","address":"Vesangantie 75, 40660 Jyväskylä","lat":62.2557614,"lng":25.634468,"operator":"Suomen Pakkauskierrätys RINKI Oy","materials":["kartonki","lasi","muovi","paperi","pienmetalli"]},{"id":58,"name":"Ruoke","address":"Ruokkeentie, 40660 Jyväskylä","lat":62.2653034,"lng":25.618063,"operator":"Suomen keräyspaperi tuottajayhteisö Oy","materials":["paperi"]}];
  const MATERIALS = {
    'ajoneuvoakut (lyijy)':['Ajoneuvoakut','Vehicle batteries'],
    'energiajäte':['Energiajäte','Energy waste'],
    'kannettavatakut':['Kannettavat akut','Portable batteries'],
    'kartonki':['Kartonki','Cardboard'],
    'kyllästetty puu':['Kyllästetty puu','Treated wood'],
    'lamput':['Lamput','Lamps'],
    'lasi':['Lasi','Glass'],
    'muovi':['Muovi','Plastic'],
    'paperi':['Paperi','Paper'],
    'paristot':['Paristot','Batteries'],
    'pienmetalli':['Pienmetalli','Small metal'],
    'puu':['Puu','Wood'],
    'puutarhajäte':['Puutarhajäte','Garden waste'],
    'sekajäte':['Sekajäte','Mixed waste'],
    'sähkölaitteet':['Sähkölaitteet','Electronics'],
    'tekstiilit':['Tekstiilit','Textiles'],
    'vaarallinen jäte':['Vaarallinen jäte','Hazardous waste']
  };
  const labels = {
    all:['Kaikki materiaalit','All materials'], count:['tietuetta','records'], search:['Hae nimellä tai osoitteella','Search name or address'],
    empty:['Ei hakua vastaavia pisteitä. Kokeile toista hakua.','No matching records. Try another search.'],
    prompt:['Valitse karttamerkki tai piste listalta.','Select a marker or a point from the list.'],
    accepts:['Aineiston mukaan vastaanottaa','Accepted in the archived dataset'],
    shared:['Samassa sijainnissa','At this location'],
    tilefail:['Taustakartta ei latautunut kokonaan. Pisteet ja suodatus toimivat silti.','Some map tiles did not load. Markers and filtering still work.'],
    marker:['kierrätyspistettä samassa sijainnissa','recycling-point records at one location'],
    locate:['Näytä kartalla','Show on map']
  };
  const lang = () => document.documentElement.dataset.l === 'en' ? 1 : 0;
  const t = key => labels[key][lang()];
  const materialName = key => MATERIALS[key]?.[lang()] || key;
  const norm = val => String(val).normalize('NFKC').toLocaleLowerCase(lang() ? 'en' : 'fi').trim();
  const el = (tag, cls, content) => {const node=document.createElement(tag);if(cls)node.className=cls;if(content!==undefined)node.textContent=content;return node;};
  const WORLD = z => 256 * 2 ** z;
  const clamp = (v, min, max) => Math.min(max,Math.max(min,v));
  const project = (lat,lng,z) => {
    const s = Math.sin(clamp(lat,-85.05112878,85.05112878)*Math.PI/180), w = WORLD(z);
    return {x:(lng+180)/360*w,y:(0.5-Math.log((1+s)/(1-s))/(4*Math.PI))*w};
  };
  const unproject = (x,y,z) => {
    const w=WORLD(z);
    return {lng:x/w*360-180,lat:Math.atan(Math.sinh(Math.PI*(1-2*y/w)))*180/Math.PI};
  };
  const bounds = {
    minLat:Math.min(...RECORDS.map(p=>p.lat)),maxLat:Math.max(...RECORDS.map(p=>p.lat)),
    minLng:Math.min(...RECORDS.map(p=>p.lng)),maxLng:Math.max(...RECORDS.map(p=>p.lng))
  };
  let zoom=12, center={lat:(bounds.minLat+bounds.maxLat)/2,lng:(bounds.minLng+bounds.maxLng)/2};
  let filtered=RECORDS.slice(), selected=null, active=false, fitted=false, scheduled=false, drag=null;
  let groups=[], tileNodes=new Map(), markerNodes=[];
  const maxZoom=17,minZoom=10;

  function populateOptions() {
    const value=material.value;
    material.replaceChildren(new Option(t('all'),''));
    Object.keys(MATERIALS).sort((a,b)=>materialName(a).localeCompare(materialName(b),lang()?'en':'fi')).forEach(key=>material.append(new Option(materialName(key),key)));
    material.value=value;
    search.placeholder=t('search');
  }
  function applyFilters() {
    const q=norm(search.value), cat=material.value;
    filtered=RECORDS.filter(p=>(!cat||p.materials.includes(cat))&&(!q||norm([p.name,p.address,p.operator,...p.materials.map(materialName)].join(' ')).includes(q)));
    if (!filtered.some(p=>p.id===selected)) selected=null;
    const grouped=new Map();
    for(const p of filtered) {
      const key=p.lat+','+p.lng;
      if (!grouped.has(key)) grouped.set(key,[]);
      grouped.get(key).push(p);
    }
    groups=[...grouped.values()];
    count.textContent=filtered.length+' / '+RECORDS.length+' '+t('count');
    renderList(); renderDetail(); rebuildMarkers(); schedule();
  }
  function renderList() {
    list.replaceChildren();
    if (!filtered.length) {list.append(el('p','loop-empty',t('empty')));return;}
    const fragment=document.createDocumentFragment();
    for(const p of filtered) {
      const button=el('button','loop-result'); button.type='button';button.dataset.point=String(p.id);
      button.setAttribute('aria-pressed',String(selected===p.id));
      button.append(el('strong','',p.name),el('span','loop-result-address',p.address));
      button.addEventListener('click',()=>select(p.id,true));
      fragment.append(button);
    }
    list.append(fragment);
  }
  function updateSelection() {
    list.querySelectorAll('[data-point]').forEach(n=>n.setAttribute('aria-pressed',String(Number(n.dataset.point)===selected)));
    markerNodes.forEach(({node,points})=>node.setAttribute('aria-pressed',String(points.some(p=>p.id===selected))));
  }
  function renderDetail() {
    detail.replaceChildren();
    const p=filtered.find(p=>p.id===selected);
    if(!p) {detail.append(el('p','loop-empty',t('prompt')));return;}
    detail.append(el('h5','',p.name),el('p','loop-address',p.address),el('p','loop-operator',p.operator));
    detail.append(el('strong','loop-material-heading',t('accepts')));
    const tags=el('div','loop-material-tags');
    p.materials.forEach(k=>tags.append(el('span','chip',materialName(k))));
    detail.append(tags);
    const siblings=filtered.filter(other=>other.id!==p.id&&other.lat===p.lat&&other.lng===p.lng);
    if(siblings.length){
      const shared=el('div','loop-shared');shared.append(el('span','',t('shared')+':'));
      siblings.forEach(other=>{const b=el('button','loop-inline',other.name);b.type='button';b.addEventListener('click',()=>select(other.id,false));shared.append(b);});
      detail.append(shared);
    }
  }
  function select(id,focusMap) {
    const p=filtered.find(p=>p.id===id);if(!p)return;
    selected=id;updateSelection();renderDetail();
    if(focusMap){center={lat:p.lat,lng:p.lng};zoom=Math.max(zoom,14);schedule();}
  }
  function rebuildMarkers() {
    markers.replaceChildren();
    markerNodes=groups.map(points=>{
      const p=points[0], b=el('button','loop-marker',points.length>1?String(points.length):'');
      b.type='button';
      b.title=points.map(p=>p.name).join(' / ');
      b.setAttribute('aria-label',points.length>1?points.length+' '+t('marker')+': '+b.title:p.name);
      b.setAttribute('aria-pressed',String(points.some(p=>p.id===selected)));
      b.addEventListener('click',()=>select(p.id,false));
      markers.append(b);return {node:b,p,points};
    });
  }
  function fit() {
    if(!map.clientWidth||!map.clientHeight)return;
    center={lat:(bounds.minLat+bounds.maxLat)/2,lng:(bounds.minLng+bounds.maxLng)/2};
    for(let z=15;z>=minZoom;z--){
      const nw=project(bounds.maxLat,bounds.minLng,z),se=project(bounds.minLat,bounds.maxLng,z);
      if(se.x-nw.x<=map.clientWidth-64&&se.y-nw.y<=map.clientHeight-64){zoom=z;break;}
      zoom=minZoom;
    }
  }
  function constrain() {
    center.lat=clamp(center.lat,bounds.minLat-.16,bounds.maxLat+.16);
    center.lng=clamp(center.lng,bounds.minLng-.3,bounds.maxLng+.3);
  }
  function schedule() {
    if(!active||scheduled)return;
    scheduled=true;requestAnimationFrame(()=>{scheduled=false;renderMap();});
  }
  function status() {
    tileStatus.hidden=![...tileNodes.values()].some(entry=>entry.failed);
    tileStatus.textContent=tileStatus.hidden?'':t('tilefail');
  }
  function renderMap() {
    if(!active||!map.clientWidth||!map.clientHeight)return;
    const w=map.clientWidth,h=map.clientHeight,c=project(center.lat,center.lng,zoom),left=c.x-w/2,top=c.y-h/2,limit=2**zoom;
    const keep=new Set();
    for(let i=Math.floor(left/256);i<=Math.floor((left+w-1)/256);i++){
      for(let j=Math.floor(top/256);j<=Math.floor((top+h-1)/256);j++){
        if(j<0||j>=limit||i<0||i>=limit)continue;
        const key=zoom+'/'+i+'/'+j;keep.add(key);
        let entry=tileNodes.get(key);
        if(!entry) {
          const image=el('img','loop-tile');image.alt='';image.draggable=false;image.decoding='async';
          entry={image,failed:false};
          image.addEventListener('error',()=>{entry.failed=true;image.classList.add('loop-tile-error');status();});
          image.addEventListener('load',()=>{entry.failed=false;status();});
          image.src='https://tile.openstreetmap.org/'+key+'.png';
          tileNodes.set(key,entry);tiles.append(image);
        }
        entry.image.style.transform='translate('+Math.round(i*256-left)+'px,'+Math.round(j*256-top)+'px)';
      }
    }
    for(const [key,entry] of tileNodes)if(!keep.has(key)){entry.image.remove();tileNodes.delete(key);}
    for(const {node,p} of markerNodes) {
      const pt=project(p.lat,p.lng,zoom), x=pt.x-left,y=pt.y-top;
      node.style.left=x+'px';node.style.top=y+'px';
      node.hidden=x<-20||y<-20||x>w+20||y>h+20;
    }
    $('loop-zoom-in').disabled=zoom>=maxZoom;$('loop-zoom-out').disabled=zoom<=minZoom;
    status();
  }
  function changeZoom(delta){
    zoom=clamp(zoom+delta,minZoom,maxZoom);schedule();
  }
  function move(dx,dy){
    const c=project(center.lat,center.lng,zoom);
    center=unproject(c.x+dx,c.y+dy,zoom);constrain();schedule();
  }
  map.addEventListener('pointerdown',event=>{
    if(event.button!==0||event.target.closest('button,a'))return;
    drag={x:event.clientX,y:event.clientY};map.setPointerCapture(event.pointerId);map.classList.add('loop-dragging');
  });
  map.addEventListener('pointermove',event=>{
    if(!drag)return;
    move(drag.x-event.clientX,drag.y-event.clientY);drag={x:event.clientX,y:event.clientY};
  });
  const endDrag=()=>{drag=null;map.classList.remove('loop-dragging');};
  map.addEventListener('pointerup',endDrag);map.addEventListener('pointercancel',endDrag);map.addEventListener('lostpointercapture',endDrag);
  map.addEventListener('keydown',event=>{
    if(event.target!==map)return;
    const action={ArrowLeft:()=>move(-80,0),ArrowRight:()=>move(80,0),ArrowUp:()=>move(0,-80),ArrowDown:()=>move(0,80),'+':()=>changeZoom(1),'=':()=>changeZoom(1),'-':()=>changeZoom(-1)};
    if(action[event.key]){event.preventDefault();action[event.key]();}
  });
  $('loop-zoom-in').addEventListener('click',()=>changeZoom(1));
  $('loop-zoom-out').addEventListener('click',()=>changeZoom(-1));
  $('loop-reset-view').addEventListener('click',()=>{fit();schedule();});
  search.addEventListener('input',applyFilters);material.addEventListener('change',applyFilters);
  $('loop-clear').addEventListener('click',()=>{search.value='';material.value='';selected=null;applyFilters();fit();schedule();});
  const refreshLang=()=>{populateOptions();applyFilters();status();};
  new MutationObserver(refreshLang).observe(document.documentElement,{attributes:true,attributeFilter:['data-l']});
  populateOptions();applyFilters();
  function activate(){
    if(active)return;active=true;fit();fitted=true;schedule();
    new ResizeObserver(()=>{if(!fitted){fit();fitted=true;}schedule();}).observe(map);
  }
  if('IntersectionObserver' in window){
    const observer=new IntersectionObserver(entries=>{if(entries.some(e=>e.isIntersecting)){activate();observer.disconnect();}}, {rootMargin:'160px'});
    observer.observe(root);
  }else activate();
})();
