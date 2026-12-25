# `web/style.css`

- SHA-256: `b9a62f345fa852667b263c5afd894e78bc6e03f15d3037caf80c331a3dcb3c46`
- EOL: `lf`

````css
:root{
  --bg:#eef1f3; --surface:#fff; --surface2:#f6f8f9; --line:#d9dfe3; --line2:#e8ecee; --text:#17242b; --muted:#5c6b74; --faint:#8a979f;
  --accent:#14576f; --accent-ink:#fff; --accent-soft:#dcebf1; --sel:#14576f; --sel-ink:#fff; --hover:#eaf1f4;
  --chrome:#14323f; --chrome2:#1c4253; --chrome-ink:#e8f1f5; --chrome-mute:#97b3c0;
  --good:#006c10; --warn:#8a5a00; --bad:#b3262c; --live:#dc3c3d; --mark:#ffe08a;
  --s1:#257de0; --s2:#f47230; --s3:#00b894; --s4:#f2a600; --s5:#ee7fac; --s6:#008a17; --s7:#6a4ce2; --s8:#ec4647; --grid:#e7e7e7; --axis:#c2c2c2;
  --ui:"Segoe UI Variable Text","Segoe UI","Microsoft JhengHei UI","PingFang TC","Noto Sans TC",sans-serif;
  --mono:"Cascadia Mono",Consolas,"Microsoft JhengHei UI",monospace;
  --shadow:0 10px 34px rgba(12,34,44,.2); color-scheme:light;
}
:root[data-theme=dark]{
  --bg:#0f1518; --surface:#171e22; --surface2:#1d262b; --line:#2e3a41; --line2:#253037; --text:#e4ebee; --muted:#9aaab3; --faint:#71828c;
  --accent:#4ba3c3; --accent-ink:#06171e; --accent-soft:#1d3943; --sel:#2a6b84; --sel-ink:#fff; --hover:#212c32;
  --chrome:#0b1013; --chrome2:#1a252b; --chrome-ink:#e4ebee; --chrome-mute:#8297a1;
  --good:#53c556; --warn:#f0b64a; --bad:#ff8085; --live:#f05a5b; --mark:#6b5410;
  --s1:#338ced; --s2:#e76624; --s3:#00a888; --s4:#d28e05; --s5:#e24d8b; --s6:#0aac23; --s7:#9887ef; --s8:#eb6263; --grid:#2a343a; --axis:#47545b;
  --shadow:0 12px 38px rgba(0,0,0,.6); color-scheme:dark;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{display:grid;grid-template:"top top" 46px "nav main" minmax(0,1fr) "foot foot" 25px / 76px minmax(0,1fr);background:var(--bg);color:var(--text);font:13px/1.5 var(--ui);overflow:hidden}
button,input,select,textarea{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
h1,h2,h3{margin:0;font-weight:600;text-wrap:balance}
h1{font-size:20px} h2{font-size:15px} h3{font-size:13px}
svg.i{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round;flex:none}
.mono{font-family:var(--mono);font-size:12px}
.muted{color:var(--muted)} .num{text-align:right;font-variant-numeric:tabular-nums}
a{color:var(--accent)} .grow{flex:1;min-width:0} .hide{display:none!important}

/* chrome */
#top{grid-area:top;display:flex;align-items:center;gap:14px;padding:0 12px;background:var(--chrome);color:var(--chrome-ink)}
#top :focus-visible,#nav :focus-visible{outline-color:#fff}
.brand{display:flex;gap:9px;align-items:center;font-size:15px;width:112px}
.transport{display:flex;gap:4px}
.tb{display:inline-flex;align-items:center;gap:6px;height:30px;padding:0 10px;border:0;border-radius:6px;background:transparent;color:var(--chrome-ink);white-space:nowrap}
.tb:hover:not(:disabled){background:var(--chrome2)} .tb:disabled{opacity:.38;cursor:default}
.tb.go{background:#1f8a4c;color:#fff} .tb.go:hover:not(:disabled){background:#25a05a} .tb.stop{background:var(--live);color:#fff}
.capname{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--chrome-mute)}
.live{flex:1;display:flex;justify-content:flex-end;align-items:center;gap:16px;min-width:0;overflow:hidden}
.live .stat{white-space:nowrap;font-variant-numeric:tabular-nums} .live .stat i{font-style:normal;color:var(--chrome-mute);margin-right:5px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--live);display:inline-block;animation:pulse 1.4s infinite}
@keyframes pulse{50%{opacity:.35}}
.topright{display:flex;gap:4px;align-items:center}
.badge{display:inline-flex;align-items:center;gap:5px;padding:1px 8px;border-radius:10px;font-size:12px;background:var(--surface2);border:1px solid var(--line);white-space:nowrap}
.badge.good{color:var(--good)} .badge.warn{color:var(--warn)} .badge.bad{color:var(--bad)}
#nav{grid-area:nav;background:var(--chrome);padding:6px;display:flex;flex-direction:column;gap:2px;overflow-y:auto;scrollbar-width:none}
#nav button{border:0;background:none;color:var(--chrome-mute);border-radius:8px;padding:7px 2px 5px;display:flex;flex-direction:column;align-items:center;gap:2px;font-size:11.5px}
#nav button svg{width:19px;height:19px} #nav button:hover{background:var(--chrome2);color:var(--chrome-ink)}
#nav button[aria-current=page]{background:var(--chrome2);color:#fff;box-shadow:inset 3px 0 0 var(--s2)}
#nav .sp{flex:1}
#foot{grid-area:foot;display:flex;gap:18px;align-items:center;padding:0 12px;border-top:1px solid var(--line);background:var(--surface);color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden}
#main{grid-area:main;min-width:0;min-height:0;position:relative}
.page{position:absolute;inset:0;overflow:auto;padding:20px 24px 40px} .page.flush{padding:0;overflow:hidden;display:flex;flex-direction:column}
.head{display:flex;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap} .head p{margin:0;color:var(--muted)}

/* controls */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:30px;padding:0 12px;border:1px solid var(--line);border-radius:6px;background:var(--surface);white-space:nowrap}
.btn:hover:not(:disabled){background:var(--hover)} .btn:disabled{opacity:.5;cursor:default}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)} .btn.primary:hover:not(:disabled){filter:brightness(1.1)}
.btn.danger{color:var(--bad)} .btn.sm{height:25px;padding:0 8px;font-size:12px} .btn.icon{padding:0;width:30px} .btn.sm.icon{width:25px}
.btn[aria-pressed=true]{background:var(--accent-soft);border-color:var(--accent)}
.in{height:30px;border:1px solid var(--line);border-radius:6px;background:var(--surface);padding:0 9px;min-width:0} textarea.in{height:auto;padding:7px 9px}
.in.sm{height:25px}
label.f{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--muted)} label.f .in{color:var(--text);font-size:13px}
label.c{display:inline-flex;align-items:center;gap:7px;white-space:nowrap} input[type=checkbox]{accent-color:var(--accent);width:15px;height:15px;margin:0}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:8px;min-width:0} .panel>header{display:flex;align-items:center;gap:10px;padding:10px 14px;border-bottom:1px solid var(--line2);flex-wrap:wrap} .panel>.body{padding:14px}
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);margin-bottom:16px;overflow-x:auto;flex:none}
.tabs button{border:0;background:none;padding:8px 13px;color:var(--muted);border-bottom:2px solid transparent;white-space:nowrap;margin-bottom:-1px} .tabs button:hover{color:var(--text)} .tabs button[aria-selected=true]{color:var(--text);border-color:var(--accent);font-weight:600}
.empty{padding:44px 20px;text-align:center;color:var(--muted)} .empty h2{color:var(--text);margin-bottom:6px} .empty .btn{margin-top:14px}
.note{padding:10px 13px;border-radius:7px;border:1px solid var(--line);background:var(--surface);display:flex;gap:10px;align-items:center;margin-bottom:12px} .note.warn{border-color:color-mix(in oklab,var(--s4) 55%,var(--line));background:color-mix(in oklab,var(--s4) 9%,var(--surface))}

/* filter bar */
.fbar{display:flex;gap:6px;align-items:center;padding:7px 10px;background:var(--surface);border-bottom:1px solid var(--line);flex:none}
.fwrap{position:relative;flex:1;min-width:120px} .fwrap input{width:100%;height:31px;font-family:var(--mono);font-size:13px;padding:0 64px 0 32px}
.fwrap .lead{position:absolute;left:9px;top:8px;color:var(--faint)} .fwrap .clr{position:absolute;right:4px;top:3px;height:25px}
.fwrap input.ok{border-color:var(--s6);background:color-mix(in oklab,var(--s6) 7%,var(--surface))} .fwrap input.err{border-color:var(--bad);background:color-mix(in oklab,var(--s8) 8%,var(--surface))}
.ferr{position:absolute;top:35px;left:0;z-index:30;background:var(--surface);border:1px solid var(--bad);color:var(--bad);padding:6px 10px;border-radius:6px;box-shadow:var(--shadow);max-width:100%}
.ac{position:absolute;top:34px;left:0;z-index:31;min-width:min(480px,100%);max-height:300px;overflow:auto;background:var(--surface);border:1px solid var(--line);border-radius:7px;box-shadow:var(--shadow);padding:4px}
.ac div{display:flex;gap:12px;padding:4px 9px;border-radius:5px;cursor:pointer;font-family:var(--mono);font-size:12px} .ac div span{color:var(--muted);font-family:var(--ui);margin-left:auto;text-align:right} .ac div.on,.ac div:hover{background:var(--accent-soft)}
.chips{display:flex;gap:5px;padding:5px 10px;border-bottom:1px solid var(--line);background:var(--surface2);overflow-x:auto;flex:none;scrollbar-width:thin}
.chip{border:1px solid var(--line);background:var(--surface);border-radius:12px;padding:0 10px;height:22px;font-size:12px;white-space:nowrap} .chip:hover{border-color:var(--accent)}

/* packet list */
.split{flex:1;min-height:0;display:flex;flex-direction:column}
.plist{flex:1 1 55%;min-height:90px;display:flex;flex-direction:column;background:var(--surface);overflow:hidden;position:relative}
.phead,.prow{display:grid;grid-template-columns:var(--cols)} .phead{background:var(--surface2);border-bottom:1px solid var(--line);font-size:12px;color:var(--muted);flex:none;padding-right:14px}
.phead>div{position:relative;padding:4px 8px;cursor:pointer;user-select:none;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;border-right:1px solid var(--line2)} .phead>div:hover{color:var(--text)}
.phead .rz{position:absolute;right:0;top:0;bottom:0;width:7px;cursor:col-resize}
.pscroll{flex:1;overflow-y:scroll;overflow-x:hidden;position:relative;outline:none} .pview{position:sticky;top:0;height:0;overflow:visible} .pview>div{position:absolute;left:0;right:0;top:0}
.prow{height:22px;line-height:22px;font-family:var(--mono);font-size:12px;cursor:default;background:var(--rb,transparent);color:var(--rf,inherit)}
:root[data-theme=dark] .prow{background:color-mix(in oklab,var(--rb,var(--surface)) 13%,var(--surface));color:var(--text);box-shadow:inset 3px 0 0 var(--rb,transparent)}
.prow>div{padding:0 8px;overflow:hidden;white-space:nowrap;text-overflow:ellipsis} .prow .r{text-align:right}
.prow:hover{filter:brightness(.97)} :root[data-theme=dark] .prow:hover{filter:brightness(1.25)}
.prow.sel,:root[data-theme=dark] .prow.sel{background:var(--sel);color:var(--sel-ink);filter:none}
.prow.mk>div:first-child::before{content:"◆ ";color:var(--s2)} .prow.cm>div:first-child::after{content:" ✎"} .prow.load{color:var(--faint)}
.prow.rel>div:first-child{box-shadow:inset 3px 0 0 var(--s7)}
.gut{flex:none;background:var(--line2);position:relative} .gut.h{height:5px;cursor:row-resize} .gut.v{width:5px;cursor:col-resize} .gut:hover{background:var(--accent)}
.lower{flex:1 1 45%;min-height:80px;display:flex;min-width:0} .tree{flex:1 1 52%;overflow:auto;background:var(--surface);padding:4px 0;min-width:120px} .hexp{flex:1 1 48%;display:flex;flex-direction:column;background:var(--surface);min-width:120px}
.tn>.tl{display:flex;padding:0 8px 0 calc(6px + var(--d)*15px);cursor:default;line-height:20px;white-space:pre;font-family:var(--mono);font-size:12px} .tn>.tl:hover{background:var(--hover)} .tn>.tl.sel{background:var(--accent-soft)}
.tn.top>.tl{background:var(--surface2);border-bottom:1px solid var(--line2)} .tn.top>.tl.sel{background:var(--accent-soft)}
.tw{width:15px;flex:none;color:var(--faint);border:0;background:none;padding:0;font-size:10px;line-height:20px} .tn.x>.tk{display:none}
.tl.s4,.tl.s3{color:var(--bad)} .tl.s2{color:var(--warn)}
.htabs{display:flex;border-bottom:1px solid var(--line2);font-size:12px;flex:none} .htabs button{border:0;background:none;padding:4px 10px;color:var(--muted)} .htabs button[aria-selected=true]{color:var(--text);box-shadow:inset 0 -2px 0 var(--accent)}
.hex{flex:1;overflow:auto;padding:5px 10px;font:12px/18px var(--mono);white-space:pre} .hex .o{color:var(--faint)} .hex mark{background:var(--accent);color:var(--accent-ink)} .hex mark.hv{background:var(--mark);color:inherit}

/* tables */
.tbl{border:1px solid var(--line);border-radius:8px;background:var(--surface);overflow:auto;max-height:100%}
table{border-collapse:collapse;width:100%;font-size:12.5px} th,td{text-align:left;padding:5px 10px;white-space:nowrap;border-bottom:1px solid var(--line2);max-width:460px;overflow:hidden;text-overflow:ellipsis} th{position:sticky;top:0;background:var(--surface2);color:var(--muted);font-weight:500;z-index:1} th.s{cursor:pointer} th.s:hover{color:var(--text)} th.num,td.num{text-align:right;font-variant-numeric:tabular-nums} tbody tr:hover{background:var(--hover)} tr.link{cursor:pointer}
td .sub{color:var(--muted);font-size:11.5px} td .bar{display:inline-block;height:9px;background:var(--s1);border-radius:0 4px 4px 0;min-width:2px;vertical-align:middle}
.tools{display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap}

/* stat figures */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));border:1px solid var(--line);border-radius:8px;background:var(--surface);margin-bottom:16px;overflow:hidden} .kpis>div{padding:12px 16px;border-right:1px solid var(--line2);margin-right:-1px} .kpis span{color:var(--muted);font-size:12px;display:block} .kpis b{font-size:21px;font-weight:600;line-height:1.35}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(420px,100%),1fr));gap:16px;margin-bottom:16px}
.chart{position:relative;width:100%} .chart svg{display:block;width:100%} .chart text{fill:var(--muted);font:11px var(--ui)} .tip{position:absolute;pointer-events:none;background:var(--surface);border:1px solid var(--line);border-radius:6px;box-shadow:var(--shadow);padding:6px 10px;font-size:12px;white-space:nowrap;z-index:5}
.key{width:11px;height:11px;border-radius:3px;display:inline-block;margin-right:6px;vertical-align:-1px;flex:none} .legend{display:flex;gap:16px;flex-wrap:wrap;font-size:12px;margin-bottom:8px}

/* capture */
.cap{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(280px,1fr);gap:18px;align-items:start} @media(max-width:1000px){.cap{grid-template-columns:minmax(0,1fr)}}
.if{display:grid;grid-template-columns:20px 26px minmax(0,1fr) 120px 96px;gap:10px;align-items:center;padding:9px 14px;border-bottom:1px solid var(--line2);cursor:pointer} .if:last-child{border:0} .if:hover{background:var(--hover)} .if.on{background:var(--accent-soft)} .if.off{opacity:.6}
.if b{font-weight:600} .if small{display:block;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap} .if .k{color:var(--s1)} .if .k.usb{color:var(--s2)} .if .k.demo{color:var(--s7)} .if svg.sp{width:120px;height:26px;overflow:visible}
.sect{padding:7px 14px;background:var(--surface2);color:var(--muted);font-size:12px;border-bottom:1px solid var(--line2)}
.form{display:grid;grid-template-columns:1fr 1fr;gap:12px} .form .w{grid-column:1/-1}
.drop{outline:3px dashed var(--accent);outline-offset:-10px}

/* overlay */
.dim{position:fixed;inset:0;background:rgba(8,20,26,.45);display:grid;grid-template:minmax(0,1fr)/minmax(0,1fr);place-items:center;z-index:100;padding:20px}
.dlg{background:var(--surface);border-radius:10px;box-shadow:var(--shadow);width:min(560px,100%);max-height:100%;display:flex;flex-direction:column} .dlg.big{width:min(1180px,100%);height:min(860px,100%)}
.dlg>header{display:flex;align-items:center;gap:10px;padding:13px 16px;border-bottom:1px solid var(--line2)} .dlg>.body{padding:16px;overflow:auto;flex:1;min-height:0} .dlg>footer{display:flex;gap:8px;justify-content:flex-end;padding:12px 16px;border-top:1px solid var(--line2);flex-wrap:wrap;align-items:center}
.menu{position:fixed;z-index:120;background:var(--surface);border:1px solid var(--line);border-radius:8px;box-shadow:var(--shadow);padding:4px;min-width:200px;max-width:420px;max-height:80vh;overflow:auto} .menu button{display:flex;width:100%;gap:20px;justify-content:space-between;border:0;background:none;text-align:left;padding:5px 11px;border-radius:5px} .menu button:hover,.menu button:focus{background:var(--accent-soft);outline:0} .menu button:disabled{opacity:.45} .menu hr{border:0;border-top:1px solid var(--line2);margin:4px 0} .menu .t{padding:4px 11px;color:var(--muted);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap} kbd{font:11px var(--mono);color:var(--faint)}
#toasts{position:fixed;right:16px;bottom:38px;display:flex;flex-direction:column;gap:8px;z-index:200;max-width:440px} .toast{background:var(--chrome);color:var(--chrome-ink);padding:10px 14px;border-radius:7px;box-shadow:var(--shadow);border:1px solid var(--chrome2);overflow-wrap:anywhere} .toast.bad{border-left:4px solid var(--live)}
.stream{font:12px/1.55 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere} .stream .d0{color:var(--s8)} .stream .d1{color:var(--s1)} .stream span{cursor:pointer} .stream span:hover{background:var(--hover)}
.find{display:flex;gap:8px;align-items:center;padding:6px 10px;background:var(--accent-soft);border-bottom:1px solid var(--line);flex:none}
.finding{display:grid;grid-template-columns:64px minmax(0,1fr) auto;gap:14px;align-items:center;padding:12px 14px;border-bottom:1px solid var(--line2)} .finding:last-child{border:0} .finding .badge{justify-self:start} .finding p{margin:2px 0 0;color:var(--muted)}
.dev{padding:14px;border-bottom:1px solid var(--line2)} .dev:last-child{border:0} .dev h3{font-size:14px}
.flow{overflow:auto;max-height:calc(100vh - 260px)} .flow text{font:11.5px var(--mono);fill:var(--text)} .flow .ln{stroke:var(--line)} .flow g.r{cursor:pointer} .flow g.r:hover rect{fill:var(--hover)}
.crule{display:grid;grid-template-columns:20px 130px minmax(120px,1fr) 38px 38px 100px 84px;gap:8px;align-items:center;padding:4px 0} .crule input[type=color]{width:38px;height:26px;padding:0;border:1px solid var(--line);border-radius:5px;background:none}
progress{accent-color:var(--accent);width:100%;height:7px}
@media(max-width:900px){.live .stat.opt{display:none}.tb span{display:none}}
@media(prefers-reduced-motion:reduce){.dot{animation:none}}
@media(forced-colors:active){.prow.sel{outline:2px solid Highlight}}

````
