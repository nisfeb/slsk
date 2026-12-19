::  slsk: Soulseek client for Urbit over %mach, as a grubbery nexus
::
::  /main.sig          the engine: owns live state, %mach sockets, timers, DNS
::  /web.sig           binds /apps/slsk and dispatches HTTP to /requests/<id>
::  /state.slsk-state  persisted engine state (credentials, shares, downloads)
::  /downloads/        completed downloads mirrored as ball mime grubs
::  /shares/           shared files mirrored as ball mime grubs
::  /requests/<id>     ephemeral HTTP request fibers
::  /rise.json         per-fiber crash backoff (+rise-later)
::
/<  *      /lib/slsk-types.hoon
/<  slsk   /lib/slsk.hoon
/<  eng    /lib/slsk-engine.hoon
/<  unzip  /lib/slsk-unzip.hoon
/&  icon       icon.svg
/&  slsk-html  index.html
=<  ^-  nexus:nexus
    |%
    ++  on-load
      |=  =ball:tarball
      ^-  bole:tarball
      =/  tile=json
        %-  pairs:enjs:format
        :~  title+s+'slsk'
            info+s+'Soulseek client over %mach'
            color+s+'#1F6F5C'
            image+s+'/grubbery/tiles/icon/slsk'
            href+s+'/apps/slsk'
            kind+s+'app'
        ==
      %+  spin:loader  ball
      :~  (manifest:loader 0)
          [%over %& [/ %'link.json'] [[/ %json] (pairs:enjs:format ~[['name' s+'slsk'] ['description' s+'Soulseek client over %mach']])]]
          [%over %& [/ %'weir.json'] [[/ %json] weir-json]]
          [%over %& [/ %'tile.json'] [[/ %json] tile]]
          [%over %& [/ %'icon.svg'] [[/ %mime] icon]]
          [%over %& [/ %'index.html'] [[/ %mime] slsk-html]]
          [%fall %& [/ %'main.sig'] [[/ %sig] ~]]
          [%fall %& [/ %'web.sig'] [[/ %sig] ~]]
          [%fall %& [/ %'state.slsk-state'] [[/ %slsk-state] fresh-state:eng]]
          [%fall %& [/ %'rise.json'] [[/ %json] [%o ~]]]
          [%fall %| /requests empty-dir:loader]
          [%fall %| /downloads empty-dir:loader]
          [%fall %| /shares empty-dir:loader]
      ==
    ::
    ++  on-file
      |=  [=rail:tarball =blot:tarball]
      ^-  spool:fiber:nexus
      |=  =prod:fiber:nexus
      =/  m  (fiber:fiber:nexus ,~)
      ^-  process:fiber:nexus
      ?+    rail  stay:m
          ::
          [~ %'web.sig']
        ;<  ~  bind:m  (rise-later prod "slsk: web")
        ;<  web=?  bind:m  (soft-bind [~ /apps/slsk])
        ?.  web
          ~&  >>>  "slsk: /sys/eyre/ is refused; grant permissions at /apps/grubbery/permits, then reload slsk"
          http-dispatch:io
        http-dispatch:io
          ::
          [~ %'main.sig']
        ;<  ~  bind:m  (rise-later prod "slsk: engine")
        ;<  clock=(unit @da)  bind:m  soft-now
        ?~  clock
          ::  jailed (no /sys/bowl.sig yet): stay quiet until approved and reloaded
          stay:m
        ;<  our=@p  bind:m  get-our:io
        ;<  eny=@uvJ  bind:m  get-entropy:io
        ;<  st=state:eng  bind:m  read-state
        =/  =env:eng  [our u.clock eny `inflate:unzip]
        =^  boot-efs  st  abet:on-boot:~(. run:eng env st ~)
        ;<  ~  bind:m  (apply-effects u.clock boot-efs)
        ;<  ~  bind:m  (save-state st)
        |-
        ;<  [=from:fiber:nexus =sage:tarball]  bind:m  take-poke-from:io
        ;<  now=@da  bind:m  get-time:io
        =/  cur-env=env:eng  [our now eny `inflate:unzip]
        ?:  =([/ %mach-connected] p.sage)
          =/  key=(unit path)  (mole |.(!<(path q.sage)))
          ?~  key  $
          =^  efs  st  abet:(on-mach-connected:~(. run:eng cur-env st ~) u.key)
          ;<  ~  bind:m  (apply-effects now efs)
          ;<  ~  bind:m  (save-state st)
          $
        ?:  =([/ %mach-received] p.sage)
          =/  msg=(unit [key=path data=octs])
            (mole |.(!<([path octs] q.sage)))
          ?~  msg  $
          =/  old-status  status.st
          =^  efs  st  abet:(on-mach-received:~(. run:eng cur-env st ~) u.msg)
          ;<  ~  bind:m  (apply-effects now efs)
          =/  persist=?
            |(!=(old-status status.st) (has-durable-effect efs))
          ;<  ~  bind:m  ?:(persist (save-state st) (pure:m ~))
          $
        ?:  =([/ %mach-closed] p.sage)
          =/  msg=(unit [key=path why=mach-wye])
            (mole |.(!<([path mach-wye] q.sage)))
          ?~  msg  $
          =^  efs  st  abet:(on-mach-closed:~(. run:eng cur-env st ~) u.msg)
          ;<  ~  bind:m  (apply-effects now efs)
          ;<  ~  bind:m  (save-state st)
          $
        ?:  =([/ %timer-wake] p.sage)
          =/  wir=(unit wire)  (mole |.(!<(wire q.sage)))
          ?~  wir  $
          =^  efs  st  abet:(on-wake:~(. run:eng cur-env st ~) u.wir |)
          ;<  ~  bind:m  (apply-effects now efs)
          $
        ?:  =([/ %http-response] p.sage)
          =/  res=(unit client-response:iris)
            (mole |.(!<(client-response:iris q.sage)))
          ?~  res  $
          =^  efs  st  abet:(on-dns:~(. run:eng cur-env st ~) u.res)
          ;<  ~  bind:m  (apply-effects now efs)
          ;<  ~  bind:m  (save-state st)
          $
        ?:  =([/slsk %req] p.sage)
          =/  req=(unit slsk-req)  (mole |.(!<(slsk-req q.sage)))
          =/  reply-road=road:tarball  [%| p.from %& q.from]
          ?~  req
            ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%err 400 'bad request']])
            $
          ?-    -.u.req
              %state
            =/  jon=json  (state-json:eng our st sea.u.req bro.u.req dir.u.req)
            ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%json jon]])
            $
          ::
              %file
            =/  pid=(unit @t)  (slaw %ux pid.u.req)
            ?~  pid
              ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%err 400 'bad pid']])
              $
            =/  data=(unit octs)  (~(get by files.st) [user.u.req u.pid])
            ?~  data
              ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%err 404 'not found']])
              $
            =/  fname=@t  (safe-name:eng name:(dir-of:slsk u.pid))
            ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%file fname u.data]])
            $
          ::
              %share
            =^  efs  st  abet:(poke:~(. run:eng cur-env st ~) [%share name.u.req data.u.req])
            ;<  ~  bind:m  (apply-effects now efs)
            ;<  ~  bind:m  (save-state st)
            ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%json [%b &]]])
            $
          ::
              %cmd
            =/  cmd=(each command tang)  (mule |.((cmd-json:eng jon.u.req)))
            ?:  ?=(%| -.cmd)
              ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%err 400 'bad command']])
              $
            =/  res=(each [(list effect) state:eng] tang)
              (mule |.(abet:(poke:~(. run:eng cur-env st ~) p.cmd)))
            ?:  ?=(%| -.res)
              ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%err 409 'conflict']])
              $
            =.  st  +.p.res
            ;<  ~  bind:m  (apply-effects now -.p.res)
            ;<  ~  bind:m  (save-state st)
            ;<  *  bind:m  (poke-soft:io reply-road [[/slsk %res] `slsk-res`[%json [%b &]]])
            $
          ==
        $
          ::
          [[%requests ~] @]
        ;<  ~  bind:m  take-kick
        ?^  prod  (pure:m ~)
        =/  eyre-id=@ta  name.rail
        ;<  [src=@p req=inbound-request:eyre]  bind:m
          (get-state-as:io ,[src=@p inbound-request:eyre])
        ?.  authenticated.req
          %+  send-simple:srv  eyre-id
          [[307 ['location' '/~/login?redirect=/apps/slsk'] ~] ~]
        ;<  our=@p  bind:m  get-our:io
        ?.  =(src our)
          (send-text eyre-id 403 'Forbidden')
        =/  [site=path args-list=quay:eyre]  (parse-url:http-utils url.request.req)
        =/  args=(map @t @t)  (~(gas by *(map @t @t)) args-list)
        ?+    [method.request.req site]  (send-text eyre-id 404 'Not found')
            [%'GET' [%apps %slsk ~]]
          (send-simple:srv eyre-id [[200 ['content-type' 'text/html; charset=utf-8'] ~] `q.slsk-html])
        ::
            [%'GET' [%apps %slsk %state ~]]
          =/  sea=(unit @ud)
            =/  v  (~(get by args) 'search')
            ?~(v ~ (rush u.v dem))
          =/  dir=(unit @ud)
            =/  v  (~(get by args) 'dir')
            ?~(v ~ (rush u.v dem))
          (ask-engine eyre-id [%state sea (~(get by args) 'browse') dir])
        ::
            [%'GET' [%apps %slsk %file ~]]
          =/  user=(unit @t)  (~(get by args) 'user')
          =/  pid=(unit @t)   (~(get by args) 'pid')
          ?:  |(?=(~ user) ?=(~ pid))
            (send-text eyre-id 400 'Missing user or pid')
          (ask-engine eyre-id [%file u.user u.pid])
        ::
            [%'POST' [%apps %slsk %share ~]]
          =/  name=(unit @t)  (~(get by args) 'name')
          ?:  |(?=(~ name) =('' u.name) ?=(~ body.request.req))
            (send-text eyre-id 400 'Missing name or body')
          (ask-engine eyre-id [%share u.name u.body.request.req])
        ::
            [%'POST' [%apps %slsk %cmd ~]]
          ?~  body.request.req
            (send-text eyre-id 400 'Empty body')
          =/  jon=(unit json)  (de:json:html q.u.body.request.req)
          ?~  jon
            (send-text eyre-id 400 'Invalid JSON')
          (ask-engine eyre-id [%cmd u.jon])
        ==
      ==
    --
|%
++  srv  http-res:io
::
++  read-state
  =/  m  (fiber:fiber:nexus ,state:eng)
  ^-  form:m
  ;<  vw=view:nexus  bind:m  (peek:io (grub-road './' 'state.slsk-state') ~)
  ?.  ?=([%file *] vw)  (pure:m fresh-state:eng)
  (pure:m (fall (mole |.(!<(state:eng (need-vase:tarball sang.vw)))) fresh-state:eng))
::
++  save-state
  |=  st=state:eng
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  ;<  *  bind:m
    (over-as-soft:io (grub-road './' 'state.slsk-state') [[/ %slsk-state] st] [/ %slsk-state])
  (pure:m ~)
::
++  has-durable-effect
  |=  efs=(list effect)
  ^-  ?
  %+  lien  efs
  |=(ef=effect ?=(?(%save-download %save-share %del-share) -.ef))
::
++  apply-effects
  |=  [now=@da efs=(list effect)]
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  |-
  ?~  efs  (pure:m ~)
  =/  ef=effect  i.efs
  ;<  ~  bind:m
    ?-    -.ef
        %mach-connect
      ;<  *  bind:m
        (poke-soft:io &+&+[/sys/mach %'main.mach-state'] [[/ %mach-connect] [key.ef addr.ef]])
      (pure:m ~)
    ::
        %mach-send
      ?:  =(0 p.data.ef)  (pure:m ~)
      ;<  *  bind:m
        (poke-soft:io &+&+[/sys/mach %'main.mach-state'] [[/ %mach-send] [key.ef data.ef]])
      (pure:m ~)
    ::
        %mach-close
      ;<  *  bind:m
        (poke-soft:io &+&+[/sys/mach %'main.mach-state'] [[/ %mach-close] key.ef])
      (pure:m ~)
    ::
        %mach-close-all
      ;<  *  bind:m
        (poke-soft:io &+&+[/sys/mach %'main.mach-state'] [[/ %mach-close-all] ~])
      (pure:m ~)
    ::
        %wait
      ;<  *  bind:m
        (soft-behn /slsk/timer [[/ %timer-set] `[wire @da]`[wire.ef (add now for.ef)]])
      (pure:m ~)
    ::
        %dns
      =/  req=request:http
        :^  %'GET'
            (cat 3 'https://cloudflare-dns.com/dns-query?type=A&name=' host.ef)
          ~[['accept' 'application/dns-json']]
          ~
      ;<  *  bind:m
        (poke-soft:io &+&+[/sys/iris %'main.iris-state'] [[/ %iris-request] req])
      (pure:m ~)
    ::
        %save-download
      =/  tag=@ta  (grub-name:eng path.ef)
      =/  dest=road:tarball  [%| 0 %& /downloads tag]
      ;<  *  bind:m
        (make-soft:io dest |+[[[/ %mime] [/application/octet-stream data.ef]] ~])
      ;<  *  bind:m
        (over-as-soft:io dest [[/ %mime] [/application/octet-stream data.ef]] [/ %mime])
      (pure:m ~)
    ::
        %save-share
      =/  tag=@ta  (grub-name:eng path.ef)
      =/  dest=road:tarball  [%| 0 %& /shares tag]
      ;<  *  bind:m
        (make-soft:io dest |+[[[/ %mime] [/application/octet-stream data.ef]] ~])
      ;<  *  bind:m
        (over-as-soft:io dest [[/ %mime] [/application/octet-stream data.ef]] [/ %mime])
      (pure:m ~)
    ::
        %del-share
      =/  tag=@ta  (grub-name:eng path.ef)
      ;<  *  bind:m  (cull-soft:io [%| 0 %& /shares tag])
      (pure:m ~)
    ==
  $(efs t.efs)
::
++  ask-engine
  |=  [eyre-id=@ta req=slsk-req]
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  ;<  err=(unit tang)  bind:m
    (poke-soft:io (grub-road '../' 'main.sig') [[/slsk %req] req])
  ?^  err
    (send-text eyre-id 503 'slsk engine unavailable')
  ;<  res=slsk-res  bind:m  take-slsk-res
  ?-    -.res
      %json
    (send-json eyre-id jon.res)
  ::
      %file
    %+  send-simple:srv  eyre-id
    :_  `data.res
    :-  200
    :~  ['content-type' 'application/octet-stream']
        ['content-disposition' (rap 3 'attachment; filename="' name.res '"' ~)]
    ==
  ::
      %err
    (send-text eyre-id code.res msg.res)
  ==
::
++  take-slsk-res
  =/  m  (fiber:fiber:nexus ,slsk-res)
  ^-  form:m
  |=  input:fiber:nexus
  :+  ~  q.state
  ?+  in  [%skip ~]
      ~  [%wait ~]
      [~ %poke * *]
    ?.  =([/slsk %res] p.sage.u.in)  [%skip ~]
    [%done !<(slsk-res q.sage.u.in)]
  ==
::
++  rise-later
  |=  [=prod:fiber:nexus msg=tape]
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  ;<  ~  bind:m  take-kick
  ?~  prod
    ;<  *  bind:m  (soft-behn /rise/rest [[/ %timer-rest] `wire`/rise])
    (pure:m ~)
  =/  key=@t  (crip msg)
  =/  note=tang  ~[leaf+"{msg}: waiting after a crash; the poke was refused"]
  =/  crash=?  !=(note u.prod)
  ;<  clock=(unit @da)  bind:m  soft-now
  ?~  clock  (rise-park note)
  =/  now=@da  u.clock
  ;<  log=json  bind:m  (read-json-grub './' 'rise.json')
  =/  row=json  (fall (~(get by (omap log)) key) [%o ~])
  =/  n=@ud
    =/  was=@ud  (fall (gn row 'n') 0)
    ?.  crash  was
    ?:((gth now (add (ms-to-da (fall (gn row 'last_ms') 0)) ~h2)) 1 +(was))
  =/  until=@da
    ?.  crash  (ms-to-da (fall (gn row 'until_ms') 0))
    (add now (min ~h1 (mul ~m1 (bex (dec (min n 7))))))
  ?.  (gth until now)  (pure:m ~)
  ;<  ~  bind:m
    =/  m  (fiber:fiber:nexus ,~)
    ?.  crash  (pure:m ~)
    ;<  *  bind:m
      %^  over-as-soft:io  (grub-road './' 'rise.json')
        :-  [/ %json]
        :-  %o
        %+  ~(put by (omap log))  key
        %-  pairs:enjs:format
        :~  ['n' (numb:enjs:format n)]
            ['last_ms' (numb:enjs:format (da-to-ms now))]
            ['until_ms' (numb:enjs:format (da-to-ms until))]
        ==
      [/ %json]
    (pure:m ~)
  ;<  set=?  bind:m
    (soft-behn /rise/set [[/ %timer-set] `[wire @da]`[/rise until]])
  (rise-park note)
::
++  take-kick
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  |=  input:fiber:nexus
  :+  ~  q.state
  ?~(in [%done ~] [%skip ~])
::
++  rise-park
  |=  note=tang
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  |=  input:fiber:nexus
  :+  ~  q.state
  ?+  in  [%wait ~]
      [~ %poke * *]
    ?.  =([/ %timer-wake] p.sage.u.in)  [%fail note]
    ?.  ?=([%rise *] !<(path q.sage.u.in))  [%wait ~]
    [%done ~]
  ==
::
++  soft-behn
  |=  [=wire =bask:tarball]
  =/  m  (fiber:fiber:nexus ,?)
  ^-  form:m
  ;<  ~  bind:m
    (send-dart:io %node wire &+&+[/sys/behn %'main.behn-state'] %poke bask)
  |=  input:fiber:nexus
  :+  ~  q.state
  ?+  in  [%skip ~]
      ~  [%wait ~]
      [~ %veto *]  [%done |]
      [~ %pack * *]
    ?.  =(wire wire.u.in)  [%skip ~]
    [%done =(~ err.u.in)]
  ==
::
++  soft-now
  =/  m  (fiber:fiber:nexus ,(unit @da))
  ^-  form:m
  ;<  ~  bind:m
    (send-dart:io %node /rise/now &+&+[/sys %'bowl.sig'] %poke [[/ %bowl-req] %now])
  ;<  first=(unit (each @da ~))  bind:m
    =/  mi  (fiber:fiber:nexus ,(unit (each @da ~)))
    ^-  form:mi
    |=  input:fiber:nexus
    :+  ~  q.state
    ?+  in  [%skip ~]
        ~  [%wait ~]
        [~ %veto *]  [%done ~]
        [~ %pack * *]  ?^(err.u.in [%done ~] [%done `[%| ~]])
        [~ %poke * *]
      ?.  =([/ %time] p.sage.u.in)  [%skip ~]
      [%done `[%& !<(@da q.sage.u.in)]]
    ==
  ?~  first  (pure:m ~)
  ?:  ?=(%| -.u.first)
    |=  input:fiber:nexus
    :+  ~  q.state
    ?+  in  [%skip ~]
        ~  [%wait ~]
        [~ %poke * *]
      ?.  =([/ %time] p.sage.u.in)  [%skip ~]
      [%done `!<(@da q.sage.u.in)]
    ==
  ;<  ~  bind:m
    =/  md  (fiber:fiber:nexus ,~)
    ^-  form:md
    |=  input:fiber:nexus
    :+  ~  q.state
    ?+  in  [%skip ~]
        ~  [%wait ~]
        [~ %pack *]  [%done ~]
    ==
  (pure:m `p.u.first)
::
++  grub-road
  |=  [pre=@t name=@t]
  ^-  road:tarball
  (cord-to-road:tarball (cat 3 pre name))
::
++  read-json-grub
  |=  [pre=@t name=@t]
  =/  m  (fiber:fiber:nexus ,json)
  ^-  form:m
  ;<  vw=view:nexus  bind:m  (peek:io (grub-road pre name) ~)
  ?.  ?=([%file *] vw)  (pure:m [%o ~])
  (pure:m (fall (mole |.(!<(json (need-vase:tarball sang.vw)))) [%o ~]))
::
++  soft-bind
  |=  =binding:eyre
  =/  m  (fiber:fiber:nexus ,?)
  ^-  form:m
  ;<  ~  bind:m
    (send-dart:io %node /bind-self &+&+[/sys/eyre %'main.server-state'] %poke [[/ %eyre-action] [%bind-self binding]])
  |=  input:fiber:nexus
  :+  ~  q.state
  ?+  in  [%skip ~]
      ~  [%wait ~]
      [~ %veto *]  [%done |]
      [~ %pack * *]
    ?.  =(/bind-self wire.u.in)  [%skip ~]
    [%done &]
  ==
::
++  send-text
  |=  [eyre-id=@ta code=@ud why=@t]
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  (send-simple:srv eyre-id [[code ~] `(as-octs:mimes:html why)])
::
++  send-json
  |=  [eyre-id=@ta =json]
  =/  m  (fiber:fiber:nexus ,~)
  ^-  form:m
  =/  bod=octs  (as-octs:mimes:html (en:json:html json))
  (send-simple:srv eyre-id [[200 ['content-type' 'application/json'] ~] `bod])
::
++  omap  |=(j=json ^-((map @t json) ?:(?=([%o *] j) p.j ~)))
++  gn
  |=  [jon=json k=@t]
  ^-  (unit @ud)
  ?.  ?=([%o *] jon)  ~
  =/  j=(unit json)  (~(get by p.jon) k)
  ?~  j  ~
  ?.  ?=([%n *] u.j)  ~
  (rush p.u.j dem)
++  ms-to-da  |=(ms=@ud `@da`(add ~1970.1.1 (div (mul ms ~s1) 1.000)))
++  da-to-ms  |=(d=@da `@ud`?:((lth d ~1970.1.1) 0 (div (mul (sub d ~1970.1.1) 1.000) ~s1)))
::
++  weir-json
  ^-  json
  =/  line  |=([r=@t w=@t] `json`(pairs:enjs:format ~[['road' s+r] ['why' s+w]]))
  %-  pairs:enjs:format
  :~  :-  'poke'
      :-  %a
      :~  (line '/sys/bowl.sig' 'read ship identity, clock, and entropy')
          (line '/sys/eyre/' 'bind /apps/slsk and serve the web UI and downloaded files')
          (line '/sys/behn/' 'schedule pings, reconnects, wishlists, upload pacing, and share-list unpacking')
          (line '/sys/iris/' 'resolve Soulseek server hostnames over DNS-over-HTTPS')
          (line '/sys/mach/' 'open outbound TCP connections to the Soulseek server and peers')
      ==
      ['peek' a+~]
      ['make' a+~]
  ==
--
