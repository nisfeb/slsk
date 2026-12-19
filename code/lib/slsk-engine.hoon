::  slsk-engine: pure soulseek state machine for the grubbery nexus
::
::    Every network, timer, DNS and file-mirror action is returned as a
::    list of $effect, so the entire protocol and state machine can be
::    unit-tested offline without a ship or %mach runtime.
::
/<  *      /lib/slsk-types.hoon
/<  slsk   /lib/slsk.hoon
/<  szlib  /lib/slsk-zlib.hoon
|%
+$  job
  $%  [%wasm body=octs]
      [%zip =flow:szlib]
      [%read r=red:slsk left=@ud =dirs]
  ==
+$  state
  $:  %0
      seed=@uvJ
      =fit
      wasm=?
      jobs=(map @t job)
      asked=(set @t)
      me=@t
      pass=@t
      host=(unit @t)
      home=(unit [ip=@if port=@ud])
      auto=?
      tries=@ud
      epoch=@ud
      ticks=@ud
      status=$~(%off ?(%off %dns %dialing %login %on))
      sbuf=octs
      next=@ud
      conns=(map @ud conn)
      wants=(jar @t purpose)
      searches=(map @ud [query=@t wish=? hits=(list result)])
      downs=(map [user=@t path=@t] down)
      incoming=(map @ud [user=@t path=@t size=@ud])
      ups=(map @ud up)
      line=(list @ud)
      slots=_2
      shares=(map @t octs)
      files=(map [user=@t path=@t] octs)
      chats=(list [user=@t mine=? text=@t])
      browses=(map @t dirs)
      rooms=(map @t room)
      room-list=(list [name=@t users=@ud])
      wishes=(list @t)
      wish-gap=_~m12
      vips=(set @t)
      vip-left=@ud
      banned=(list @t)
      parent=(unit @ud)
      seen=(list [user=@t token=@ud at=@da])
      rate=_262.144
      note=@t
  ==
+$  env
  $:  our=@p
      now=@da
      eny=@uvJ
      inf=(unit inflater:slsk)
  ==
::  limits
::
++  pace-time   ~s0..4000
++  max-frame   67.108.864
++  max-conns   150
++  max-hits    300
++  max-browse  16.777.216
++  max-raw     67.108.864
++  zip-step    16.384
++  read-step   4.000
++  idle-time   ~s90
++  probe-size  32.768
::
++  fresh-state
  ^-  state
  =/  st=state  *state
  st(wasm &)
::  +ship-name: soulseek username for this ship (@p or short cite if > 30 bytes)
::
++  ship-name
  |=  our=@p
  ^-  @t
  =/  full=@t  (scot %p our)
  ?:  (lte (met 3 full) 30)  full
  (crip (cite:title our))
::  +derive-pass: deterministic 32-hex password from our ship and persisted seed
::
++  derive-pass
  |=  [our=@p seed=@uvJ]
  ^-  @t
  %-  crip
  ((x-co:co 32) (end [3 16] (shax (jam [%slsk-password our seed]))))
::  +safe-name: sanitize a file name for HTTP headers and ball grub names
::
++  safe-name
  |=  name=@t
  ^-  @t
  =/  raw=tape
    %+  turn  (trip name)
    |=  c=@tD
    ?:  ?|  &((gte c 'a') (lte c 'z'))
            &((gte c 'A') (lte c 'Z'))
            &((gte c '0') (lte c '9'))
            =(c '.')  =(c '-')  =(c '_')  =(c ' ')
        ==
      c
    '_'
  |-  ^-  @t
  ?~  raw  'download'
  ?:  =(i.raw '.')  $(raw t.raw)
  (crip raw)
::  +grub-name: valid @ta name for mirroring downloads/shares in the ball
::
++  grub-name
  |=  path=@t
  ^-  @ta
  =/  base=@t  name:(dir-of:slsk path)
  =/  raw=tape
    %+  turn  (cass (trip base))
    |=  c=@tD
    ?:  ?|  &((gte c 'a') (lte c 'z'))
            &((gte c '0') (lte c '9'))
            =(c '-')  =(c '_')  =(c '.')
        ==
      c
    '-'
  =/  clean=tape
    |-  ^-  tape
    ?~  raw  "file"
    ?:  =(i.raw '.')  $(raw t.raw)
    raw
  =/  trimmed=tape  (scag 80 clean)
  (fall (slaw %ta (crip (weld "~." trimmed))) %file)
::  +dns-answer: extract first IPv4 A record from a DoH JSON response body
::
++  dns-answer
  |=  body=@t
  ^-  (unit @if)
  =/  jon  (de:json:html body)
  ?~  jon  ~
  ?.  ?=(%o -.u.jon)  ~
  =/  ans  (~(get by p.u.jon) 'Answer')
  ?~  ans  ~
  ?.  ?=(%a -.u.ans)  ~
  =/  all=(list json)  p.u.ans
  |-  ^-  (unit @if)
  ?~  all  ~
  =/  hit=(unit @if)
    ?.  ?=(%o -.i.all)  ~
    =/  typ  (~(get by p.i.all) 'type')
    =/  dat  (~(get by p.i.all) 'data')
    ?.  ?=([~ %n *] typ)  ~
    ?.  =('1' p.u.typ)  ~
    ?.  ?=([~ %s *] dat)  ~
    =/  got  (slaw %if (cat 3 '.' p.u.dat))
    ?~  got  ~
    `u.got
  ?^  hit  hit
  $(all t.all)
::  +cmd-json: parse a command from the web UI
::
++  cmd-json
  |=  jon=json
  ^-  command
  ?>  ?=(%o -.jon)
  =/  str  |=(k=@t (so:dejs:format (~(got by p.jon) k)))
  =/  num  |=(k=@t (ni:dejs:format (~(got by p.jon) k)))
  =/  pid  |=(k=@t `@t`(slav %ux (str k)))
  =/  cmd=@t  (str 'cmd')
  ?+  cmd  !!
    %login       [%login-host (str 'user') (str 'pass') (str 'host') (num 'port')]
    %logout      [%logout ~]
    %login-ship  [%login-ship (str 'host') (num 'port')]
    %search      [%search (str 'query')]
    %forget      [%forget (num 'token')]
    %download    [%download (str 'user') (pid 'pid') (num 'size')]
    %unshare     [%unshare (pid 'pid')]
    %reshare     [%reshare (str 'user') (pid 'pid') (str 'as')]
    %say         [%say (str 'user') (str 'text')]
    %browse      [%browse (str 'user')]
    %join        [%join (str 'room')]
    %leave       [%leave (str 'room')]
    %say-room    [%say-room (str 'room') (str 'text')]
    %rooms       [%rooms ~]
    %wish        [%wish (str 'query')]
    %unwish      [%unwish (str 'query')]
    %rate        [%rate (num 'bytes')]
    %wasm        [%wasm (bo:dejs:format (~(got by p.jon) 'on'))]
  ==
::  +state-json: everything the web page renders
::
++  state-json
  |=  [our=@p st=state sea=(unit @ud) bro=(unit @t) dir=(unit @ud)]
  ^-  json
  =,  enjs:format
  =/  pid  |=(p=@t s+(scot %ux p))
  =/  file-json
    |=  f=file
    ^-  json
    =/  att  (~(gas by *(map @ud @ud)) attrs.f)
    %-  pairs
    :~  ['name' s+name.f]
        ['pid' (pid name.f)]
        ['size' (numb size.f)]
        ['bitrate' (numb (~(gut by att) 0 0))]
        ['seconds' (numb (~(gut by att) 1 0))]
    ==
  %-  pairs
  :~  ['status' s+status.st]
      ['wasm' b+wasm.st]
      ['urwasm' s+-.fit.st]
      ['me' s+me.st]
      ['ship' s+(ship-name our)]
      ['host' s+?~(host.st '' u.host.st)]
      ['note' s+note.st]
      ['rate' (numb rate.st)]
      ['conns' (numb ~(wyt by conns.st))]
      ['parent' s+?~(parent.st '' =/(c (~(get by conns.st) u.parent.st) ?~(c '' user.u.c)))]
      ['vipLeft' (numb vip-left.st)]
      ['slots' (numb slots.st)]
      ['wishGap' (numb (div wish-gap.st ~s1))]
      ['wishes' a+(turn wishes.st |=(w=@t s+w))]
    ::
      :-  'searches'
      :-  %a
      %+  turn
        (sort ~(tap by searches.st) |=([a=[k=@ud *] b=[k=@ud *]] (gth k.a k.b)))
      |=  [token=@ud query=@t wish=? hits=(list result)]
      %-  pairs
      :~  ['token' (numb token)]
          ['query' s+query]
          ['wish' b+wish]
          ['count' (numb (lent hits))]
          :-  'hits'
          :-  %a
          %+  turn  ?.(=(`token sea) ~ (scag 100 hits))
          |=  r=result
          %-  pairs
          :~  ['user' s+user.r]
              ['free' b+free.r]
              ['speed' (numb speed.r)]
              ['queue' (numb queue.r)]
              ['count' (numb (lent files.r))]
              ['files' a+(turn (scag 100 files.r) file-json)]
          ==
      ==
    ::
      :-  'downs'
      :-  %a
      %+  turn  ~(tap by downs.st)
      |=  [[user=@t path=@t] =down]
      %-  pairs
      :~  ['user' s+user]
          ['name' s+path]
          ['pid' (pid path)]
          ['size' (numb size.down)]
          ['status' s+status.down]
          ['note' s+note.down]
          ['have' b+(~(has by files.st) [user path])]
      ==
    ::
      :-  'ups'
      :-  %a
      %+  turn  ~(tap by ups.st)
      |=  [token=@ud =up]
      %-  pairs
      :~  ['user' s+user.up]
          ['name' s+path.up]
          ['status' s+status.up]
      ==
    ::
      :-  'shares'
      :-  %a
      %+  turn  ~(tap by shares.st)
      |=  [path=@t data=octs]
      (pairs ~[['name' s+path] ['pid' (pid path)] ['size' (numb p.data)]])
    ::
      :-  'chats'
      :-  %a
      %+  turn  (flop (scag 200 chats.st))
      |=  [user=@t mine=? text=@t]
      (pairs ~[['user' s+user] ['mine' b+mine] ['text' s+text]])
    ::
      :-  'rooms'
      :-  %a
      %+  turn  ~(tap by rooms.st)
      |=  [name=@t =room]
      %-  pairs
      :~  ['name' s+name]
          ['users' a+(turn (scag 300 ~(tap in users.room)) |=(u=@t s+u))]
          :-  'log'
          :-  %a
          %+  turn  (flop (scag 200 log.room))
          |=([user=@t text=@t] (pairs ~[['user' s+user] ['text' s+text]]))
      ==
    ::
      :-  'roomList'
      :-  %a
      %+  turn  room-list.st
      |=([name=@t users=@ud] (pairs ~[['name' s+name] ['users' (numb users)]]))
    ::
      :-  'jobs'
      :-  %a
      %+  turn  ~(tap by jobs.st)
      |=  [user=@t =job]
      %-  pairs
      :~  ['user' s+user]
          ['stage' s+?-(-.job %wasm 'unpacking', %zip 'unpacking', %read 'reading')]
          :-  'done'
          %-  numb
          ?-  -.job
            %wasm  0
            %zip   (done:szlib flow.job)
            %read  (lent dirs.job)
          ==
      ==
    ::
      :-  'browses'
      :-  %a
      %+  turn  ~(tap by browses.st)
      |=  [user=@t all=dirs]
      =/  show=?  =(`user bro)
      %-  pairs
      :~  ['user' s+user]
          ['count' (numb (lent all))]
          :-  'dirs'
          :-  %a
          %+  turn  ?:(&(show ?=(~ dir)) all ~)
          |=  [dir=@t files=(list file)]
          (pairs ~[['dir' s+dir] ['n' (numb (lent files))]])
        ::
          :-  'open'
          ?.  &(show ?=(^ dir) (lth u.dir (lent all)))  ~
          =/  one  (snag u.dir all)
          %-  pairs
          :~  ['index' (numb u.dir)]
              :-  'files'
              :-  %a
              %+  turn  (scag 2.000 files.one)
              |=  f=file
              =/  full=@t  (rap 3 dir.one '\\' name.f ~)
              (file-json f(name full))
          ==
      ==
  ==
::  +run: pure state-transition door
::
++  run
  |_  [=env st=state effects=(list effect)]
  ++  abet  [(flop effects) st]
  ++  core  .
  ++  emit  |=(ef=effect core(effects [ef effects]))
  ++  dial  |=([key=path addr=mach-addr] (emit [%mach-connect key addr]))
  ++  give
    |=  [key=path data=octs]
    ?:  =(0 p.data)  core
    (emit [%mach-send key data])
  ++  hang  |=(key=path (emit [%mach-close key]))
  ++  wait  |=([=wire for=@dr] (emit [%wait wire for]))
  ++  cid-path  |=(cid=@ud `path`/c/(scot %ud cid))
  ++  tell      |=(msg=server-out (give /server (en-server:slsk msg)))
  ++  say-peer  |=([cid=@ud msg=peer] (give (cid-path cid) (en-peer:slsk msg)))
  ++  low       |=(a=@t (cass (trip a)))
  ++  use-wasm  &(wasm.st ?=(%good -.fit.st) ?=(^ inf.env))
  ++  active-inf
    ^-  (unit inflater:slsk)
    ?:(use-wasm inf.env ~)
  ::  +on-boot: fiber startup/reload hygiene
  ::
  ++  on-boot
    ^+  core
    =.  st  st(fit [%untried ~])
    =?  st  =(0 seed.st)  st(seed eny.env)
    ::  probe urwasm if available
    =?  core  ?=(^ inf.env)  (wait /probe/run ~s0)
    ::  drop any stale TCP sockets from a previous run; if auto is set, redial
    ?:  =(%off status.st)  core
    =.  core  (emit [%mach-close-all ~])
    =.  st
      %=  st
        status    %off
        sbuf      [0 0]
        conns     ~
        incoming  ~
        ups       ~
        line      ~
        wants     ~
        parent    ~
        rooms     ~
      ==
    ?.  auto.st  core
    start
  ::
  ::  commands
  ::
  ++  poke
    |=  cmd=command
    ^+  core
    ?-    -.cmd
        %login
      ?>  =(%off status.st)
      ?>  &((gth port.cmd 0) (lte port.cmd 65.535))
      =.  st
        %=  st
          me     user.cmd
          pass   pass.cmd
          host   ~
          home   `[ip.cmd port.cmd]
          auto   &
          tries  0
        ==
      start
    ::
        %login-host
      ?>  =(%off status.st)
      ?>  &((gth port.cmd 0) (lte port.cmd 65.535))
      =/  ip  (slaw %if (cat 3 '.' host.cmd))
      ?^  ip
        $(cmd [%login user.cmd pass.cmd `@if`u.ip port.cmd])
      =.  st
        %=  st
          me     user.cmd
          pass   pass.cmd
          host   `host.cmd
          home   `[.0.0.0.0 port.cmd]
          auto   &
          tries  0
        ==
      start
    ::
        %login-ship
      =?  st  =(0 seed.st)  st(seed eny.env)
      =/  sname=@t  (ship-name our.env)
      =/  word=@t
        ?:  &(=(me.st sname) !=('' pass.st))  pass.st
        (derive-pass our.env seed.st)
      $(cmd [%login-host sname word host.cmd port.cmd])
    ::
        %logout
      =/  was  status.st
      =.  core  hang-all
      =.  st  st(auto |, status %off, parent ~)
      ?:  ?=(?(%off %dns) was)  core
      (hang /server)
    ::
        %search
      ?>  =(%on status.st)
      (seek query.cmd |)
    ::
        %forget
      core(searches.st (~(del by searches.st) token.cmd))
    ::
        %download
      ?>  =(%on status.st)
      =.  downs.st  (~(put by downs.st) [user path]:cmd [size.cmd %asked ''])
      (want user.cmd [%peer ~[[%queue-upload path.cmd]]])
    ::
        %share
      =.  shares.st  (~(put by shares.st) path.cmd data.cmd)
      =.  core  (emit [%save-share path.cmd data.cmd])
      announce
    ::
        %unshare
      =.  shares.st  (~(del by shares.st) path.cmd)
      =.  core  (emit [%del-share path.cmd])
      announce
    ::
        %reshare
      =/  data=octs  (~(got by files.st) [user path]:cmd)
      =.  shares.st  (~(put by shares.st) as.cmd data)
      =.  core  (emit [%save-share as.cmd data])
      announce
    ::
        %say
      ?>  =(%on status.st)
      =.  chats.st  (scag 500 `_chats.st`[[user.cmd & text.cmd] chats.st])
      (tell [%message-user user.cmd text.cmd])
    ::
        %browse
      ?>  =(%on status.st)
      =.  asked.st  (~(put in asked.st) user.cmd)
      (want user.cmd [%peer ~[[%shares-request ~]]])
    ::
        %join
      ?>  =(%on status.st)
      (tell [%join-room room.cmd])
    ::
        %leave
      ?>  =(%on status.st)
      (tell [%leave-room room.cmd])
    ::
        %say-room
      ?>  =(%on status.st)
      (tell [%say-room room.cmd text.cmd])
    ::
        %rooms
      ?>  =(%on status.st)
      (tell [%room-list ~])
    ::
        %wish
      ?:  (lien wishes.st |=(w=@t =(w query.cmd)))  core
      core(wishes.st (snoc wishes.st query.cmd))
    ::
        %unwish
      core(wishes.st (skip wishes.st |=(w=@t =(w query.cmd))))
    ::
        %rate
      core(rate.st (max 16.384 bytes.cmd))
    ::
        %wasm
      core(wasm.st on.cmd)
    ==
  ::  +seek: start a search
  ::
  ++  seek
    |=  [query=@t wish=?]
    ^+  core
    =/  token=@ud  next.st
    =.  next.st  +(next.st)
    =.  searches.st  (~(put by searches.st) token [query wish ~])
    ?:  wish
      (tell [%wishlist-search token query])
    (tell [%file-search token query])
  ::  +start: connect to the server, resolving its name first if needed
  ::
  ++  start
    ^+  core
    =?  core  &(?=(%untried -.fit.st) ?=(^ inf.env))  (wait /probe/run ~s0)
    ?~  home.st  core
    =.  sbuf.st  [0 0]
    ?~  host.st
      =.  status.st  %dialing
      (dial /server [%if ip.u.home.st port.u.home.st])
    =.  status.st  %dns
    (emit [%dns u.host.st])
  ::  +on-dns: the answer to our DoH name lookup
  ::
  ++  on-dns
    |=  res=client-response:iris
    ^+  core
    ?.  =(%dns status.st)  core
    ?.  ?=(%finished -.res)
      ?:  ?=(%progress -.res)  core
      (lost %dns-cancelled)
    ?~  full-file.res  (lost %dns-empty)
    =/  ip  (dns-answer q.data.u.full-file.res)
    ?~  ip
      =.  note.st  'could not resolve the server name'
      (lost %dns-no-address)
    ?~  home.st  core
    =.  home.st  `[u.ip port.u.home.st]
    =.  status.st  %dialing
    (dial /server [%if u.ip port.u.home.st])
  ::  +lost: the server connection is gone; maybe try again
  ::
  ++  lost
    |=  why=*
    ^+  core
    =.  core  hang-all
    =.  st
      %=  st
        status  %off
        sbuf    [0 0]
        parent  ~
        rooms   ~
        wants   ~
      ==
    ?.  auto.st  core
    =/  delay=@dr  (mul ~s10 (bex (min tries.st 5)))
    =.  tries.st  +(tries.st)
    =.  epoch.st  +(epoch.st)
    (wait /redial/(scot %ud epoch.st) delay)
  ::  +hang-all: close every peer connection and forget what rode on them
  ::
  ++  hang-all
    ^+  core
    =/  all=(list @ud)  ~(tap in ~(key by conns.st))
    =.  core
      |-  ^+  core
      ?~  all  core
      =.  core  (hang (cid-path i.all))
      $(all t.all)
    =.  st
      %=  st
        conns     ~
        incoming  ~
        ups       ~
        line      ~
      ==
    core
  ::
  ++  orphan
    ^+  core
    =.  core  (tell [%branch-level 0])
    =.  core  (tell [%branch-root me.st])
    (tell [%have-no-parent &])
  ::
  ++  announce
    ^+  core
    ?.  =(%on status.st)  core
    =/  dirs  (silt (turn ~(tap in ~(key by shares.st)) |=(p=@t dir:(dir-of:slsk p))))
    (tell [%shared-folders-files ~(wyt in dirs) ~(wyt by shares.st)])
  ::
  ++  want
    |=  [user=@t pur=purpose]
    ^+  core
    =/  had=?  (~(has by wants.st) user)
    =.  wants.st  (~(add ja wants.st) user pur)
    ?:  had  core
    (tell [%get-peer-address user])
  ::
  ++  open-conn
    |=  [addr=mach-addr =conn]
    ^+  core
    =/  cid=@ud  next.st
    =.  next.st  +(next.st)
    =.  conns.st  (~(put by conns.st) cid conn(at now.env))
    (dial (cid-path cid) addr)
  ::
  ::  timers
  ::
  ++  on-wake
    |=  [=wire bad=?]
    ^+  core
    ?+    wire  core
        [%probe %run ~]    (probe bad)
        [%probe %judge ~]  judge
        [%pace @ ~]
      (pace (slav %ud i.t.wire))
    ::
        [%redial @ ~]
      ?.  =(epoch.st (slav %ud i.t.wire))  core
      ?.  &(auto.st =(%off status.st))  core
      start
    ::
        [%job @ ~]
      (toil (slav %t i.t.wire) bad)
    ::
        [%tick @ ~]
      ?.  =(epoch.st (slav %ud i.t.wire))  core
      ?.  =(%on status.st)  core
      =.  ticks.st  +(ticks.st)
      =?  core  =(0 (mod ticks.st 2))  (tell [%ping ~])
      =?  core  =(~ parent.st)  orphan
      =.  core  sweep
      (wait wire ~m1)
    ::
        [%wish @ ~]
      ?.  =(epoch.st (slav %ud i.t.wire))  core
      ?.  =(%on status.st)  core
      =.  core  (wait wire wish-gap.st)
      =/  all=(list @t)  wishes.st
      ?~  all  core
      =/  query=@t  i.all
      =.  wishes.st  (snoc t.all query)
      =.  searches.st
        %-  ~(gas by *(map @ud [query=@t wish=? hits=(list result)]))
        %+  skip  ~(tap by searches.st)
        |=  [k=@ud v=[query=@t wish=? hits=(list result)]]
        &(wish.v =(query query.v) =(~ hits.v))
      (seek query &)
    ==
  ::
  ++  probe
    |=  bad=?
    ^+  core
    ?:  bad
      core(fit.st [%bad ~])
    ?~  inf.env
      core(fit.st [%bad ~])
    =/  raw=octs  [probe-size (fil 3 probe-size 'a')]
    =/  out  (mule |.((u.inf.env (store:szlib raw) (mul 2 probe-size))))
    ?.  &(?=(%& -.out) =(`raw p.out))
      core(fit.st [%bad ~])
    =.  fit.st  [%trying now.env]
    (wait /probe/judge ~s0)
  ::
  ++  judge
    ^+  core
    ?.  ?=(%trying -.fit.st)  core
    ?:  (gth (sub now.env at.fit.st) ~s2)
      core(fit.st [%bad ~])
    core(fit.st [%good ~])
  ::
  ++  unzip
    |=  [user=@t body=octs]
    ^+  core
    ?.  (~(has in asked.st) user)  core
    =.  asked.st  (~(del in asked.st) user)
    ?:  (gth p.body max-browse)
      core(note.st (rap 3 'share list of ' user ' is too large to open' ~))
    =/  j
      %-  mule  |.
      ^-  job
      ?:  use-wasm
        [%wasm body]
      [%zip (begin:szlib body)]
    ?:  ?=(%| -.j)
      core(note.st (rap 3 'share list of ' user ' could not be read' ~))
    =/  busy=?  (~(has by jobs.st) user)
    =.  jobs.st  (~(put by jobs.st) user p.j)
    =.  note.st  ''
    ?:  busy  core
    (wait /job/(scot %t user) ~s0)
  ::
  ++  toil
    |=  [user=@t bad=?]
    ^+  core
    =/  j  (~(get by jobs.st) user)
    ?~  j  core
    ?:  &(bad ?=(%wasm -.u.j))
      =/  f  (mule |.((begin:szlib body.u.j)))
      ?:  ?=(%| -.f)
        core(jobs.st (~(del by jobs.st) user))
      =.  fit.st  [%bad ~]
      =.  jobs.st  (~(put by jobs.st) user [%zip p.f])
      (wait /job/(scot %t user) ~s0)
    ?:  bad
      =.  st
        %=  st
          jobs  (~(del by jobs.st) user)
          note  (rap 3 'share list of ' user ' could not be read' ~)
        ==
      core
    =/  nex  (mule |.((work u.j)))
    ?:  ?=(%| -.nex)
      =.  st
        %=  st
          jobs  (~(del by jobs.st) user)
          note  (rap 3 'share list of ' user ' could not be read' ~)
        ==
      core
    ?:  ?=(%& -.p.nex)
      =.  st
        %=  st
          jobs     (~(del by jobs.st) user)
          browses  (~(put by browses.st) user p.p.nex)
        ==
      core
    =.  jobs.st  (~(put by jobs.st) user p.p.nex)
    (wait /job/(scot %t user) ~s0)
  ::
  ++  work
    |=  j=job
    ^-  (each dirs job)
    ?-    -.j
        %wasm
      =/  r=red:slsk  [0 (need ((need inf.env) body.j max-raw))]
      =^  n  r  (g-u32:slsk r)
      [%| %read r n ~]
    ::
        %zip
      =/  f=flow:szlib  (step:szlib flow.j zip-step)
      ?>  (lte tot.f max-raw)
      ?:  live.f
        [%| %zip f]
      =/  r=red:slsk  [0 (whole:szlib f)]
      =^  n  r  (g-u32:slsk r)
      [%| %read r n ~]
    ::
        %read
      =/  r=red:slsk  r.j
      =/  left=@ud  left.j
      =/  all=dirs  dirs.j
      =/  room=@ud  read-step
      |-  ^-  (each dirs job)
      ?:  =(0 left)
        [%& (flop all)]
      ?:  =(0 room)
        [%| %read r left all]
      =^  dir    r  (g-str:slsk r)
      =^  files  r  (g-files:slsk r)
      %=  $
        left  (dec left)
        all   [[dir files] all]
        room  (sub room (min room +((lent files))))
      ==
    ==
  ::
  ++  sweep
    ^+  core
    =/  old=(list [cid=@ud =conn])
      %+  skim  ~(tap by conns.st)
      |=  [cid=@ud =conn]
      ?&  (gth now.env (add at.conn idle-time))
          ?=(?(%peer %distrib %down-init %up-init) -.mode.conn)
          !=(`cid parent.st)
      ==
    =.  core
      |-  ^+  core
      ?~  old  core
      =.  core  (hang (cid-path cid.i.old))
      $(old t.old)
    =/  stale=(list @ud)
      %+  murn  ~(tap by ups.st)
      |=  [token=@ud =up]
      ?.  &(?=(%asked status.up) (gth now.env (add since.up ~m3)))  ~
      `token
    |-  ^+  core
    ?~  stale  core
    =.  core  (drop-up i.stale)
    $(stale t.stale)
  ::
  ::  %mach events
  ::
  ++  on-mach-connected
    |=  key=path
    ^+  core
    ?:  ?=([%server ~] key)
      =.  status.st  %login
      (tell [%login me.st pass.st 177 1])
    ?.  ?=([%c @ ~] key)  core
    =/  cid=@ud  (slav %ud i.t.key)
    =/  con  (~(get by conns.st) cid)
    ?~  con  core
    =.  conns.st  (~(put by conns.st) cid u.con(open &, first ~, at now.env))
    (give key (join:slsk first.u.con))
  ::
  ++  on-mach-received
    |=  [key=path data=octs]
    ^+  core
    ?:  ?=([%server ~] key)
      (hear-server data)
    ?.  ?=([%c @ ~] key)  core
    (hear-peer (slav %ud i.t.key) data)
  ::
  ++  on-mach-closed
    |=  [key=path why=mach-wye]
    ^+  core
    ?:  ?=([%server ~] key)
      ?:  ?=([%connect %taken] why)  (hang /server)
      (lost why)
    ?.  ?=([%c @ ~] key)  core
    (shut (slav %ud i.t.key) why)
  ::
  ++  shut
    |=  [cid=@ud why=mach-wye]
    ^+  core
    =/  con  (~(get by conns.st) cid)
    ?~  con  core
    =.  conns.st  (~(del by conns.st) cid)
    =?  core  &(!open.u.con ?=(^ pierce.u.con) =(%on status.st))
      (tell [%cant-connect-to-peer u.pierce.u.con user.u.con])
    =?  core  &(!open.u.con ?=(^ tok.u.con))
      (drop-up u.tok.u.con)
    ?-    -.mode.u.con
        ?(%down-init %up-init)  core
        %peer
      ?:  open.u.con  core
      (fail-downs user.u.con 'unreachable')
    ::
        %distrib
      ?.  =(`cid parent.st)  core
      =.  parent.st  ~
      ?.  =(%on status.st)  core
      orphan
    ::
        %down
      =,  mode.u.con
      ?:  (gte got size)  core
      core(downs.st (~(put by downs.st) [user path] [size %failed 'connection closed']))
    ::
        %up
      =?  rate.st  ?=([%local %overflowed] why)  (max 16.384 (div rate.st 2))
      =?  note.st  ?=([%local %overflowed] why)  'upload cut off: peer too slow, rate halved'
      (drop-up token.mode.u.con)
    ==
  ::
  ++  fail-downs
    |=  [who=@t why=@t]
    ^+  core
    =/  dead=(list [[user=@t path=@t] =down])
      %+  skim  ~(tap by downs.st)
      |=  [[user=@t path=@t] =down]
      &(=(user who) ?=(%asked status.down))
    |-  ^+  core
    ?~  dead  core
    =.  downs.st  (~(put by downs.st) -.i.dead [size.down.i.dead %failed why])
    $(dead t.dead)
  ::
  ::  server
  ::
  ++  hear-server
    |=  new=octs
    ^+  core
    =.  sbuf.st  (append:slsk sbuf.st new)
    |-  ^+  core
    ?:  &((gte p.sbuf.st 4) (gth (cut 3 [0 4] q.sbuf.st) max-frame))
      (hang /server)
    =/  got  (take-frame:slsk sbuf.st)
    ?~  got  core
    =.  sbuf.st  rest.u.got
    =/  msg  (mule |.((de-server:slsk msg.u.got)))
    ?:  ?=(%| -.msg)
      $
    =.  core  (on-server p.msg)
    $
  ::
  ++  on-server
    |=  msg=server-in
    ^+  core
    ?-    -.msg
        %login-ok
      =.  st
        %=  st
          status  %on
          tries   0
          epoch   +(epoch.st)
          ticks   0
          parent  ~
          wants   ~
          note    ''
        ==
      =.  core  (tell [%set-status 2])
      =.  core  announce
      =.  core  (tell [%check-privileges ~])
      =.  core  (tell [%accept-children |])
      =.  core  (tell [%have-no-parent &])
      =.  core  (wait /tick/(scot %ud epoch.st) ~m1)
      (wait /wish/(scot %ud epoch.st) ~s20)
    ::
        %login-fail
      =.  auto.st  |
      =.  note.st  (cat 3 'login failed: ' reason.msg)
      (hang /server)
    ::
        %peer-address
      =/  purs=(list purpose)  (flop (~(get ja wants.st) user.msg))
      =.  wants.st  (~(del by wants.st) user.msg)
      ?:  |(=(0 ip.msg) =(0 port.msg))
        =.  core  (fail-downs user.msg 'offline')
        |-  ^+  core
        ?~  purs  core
        =?  core  ?=(?(%offer %file) -.i.purs)  (drop-up token.i.purs)
        $(purs t.purs)
      =/  addr=mach-addr  [%if ip.msg port.msg]
      |-  ^+  core
      ?~  purs  core
      =/  new  (plan user.msg i.purs)
      =?  core  ?=(^ new)  (open-conn addr u.new)
      $(purs t.purs)
    ::
        %connect-to-peer
      =?  vips.st  priv.msg  (~(put in vips.st) user.msg)
      ?:  ?|  ?=(%'D' kind.msg)
              &(?=(%'P' kind.msg) (gte ~(wyt by conns.st) max-conns))
          ==
        (tell [%cant-connect-to-peer token.msg user.msg])
      %+  open-conn  [%if ip.msg port.msg]
      :*  user.msg  |
          ~[(en-init:slsk [%pierce token.msg])]
          `token.msg  ~  now.env
          [0 0]
          ?:(?=(%'P' kind.msg) [%peer ~] [%down-init ~])
      ==
    ::
        %user-status
      =.  vips.st
        ?:  priv.msg
          (~(put in vips.st) user.msg)
        (~(del in vips.st) user.msg)
      core
    ::
        %message-user
      =.  chats.st  (scag 500 `_chats.st`[[user.msg | text.msg] chats.st])
      (tell [%message-acked id.msg])
    ::
        %file-search
      (answer user.msg token.msg query.msg)
    ::
        %relogged
      core(auto.st |, note.st 'logged in from somewhere else')
    ::
        %possible-parents
      ?.  =(~ parent.st)  core
      ?~  peers.msg
        =.  core  (tell [%branch-level 0])
        (tell [%branch-root me.st])
      =/  all=(list [user=@t ip=@if port=@ud])  peers.msg
      =/  try=(list [user=@t ip=@if port=@ud])  (scag 3 all)
      |-  ^+  core
      ?~  try  core
      =/  busy=?
        %+  lien  ~(val by conns.st)
        |=(=conn &(=(user.conn user.i.try) ?=(%distrib -.mode.conn)))
      =?  core  !busy
        %+  open-conn  [%if ip.i.try port.i.try]
        :*  user.i.try  |
            ~[(en-init:slsk [%peer-init me.st %'D' 0])]
            ~  ~  now.env
            [0 0]
            [%distrib 0 user.i.try]
        ==
      $(try t.try)
    ::
        %say-room
      =/  old  (~(get by rooms.st) room.msg)
      ?~  old  core
      =.  log.u.old  (scag 300 `_log.u.old`[[user.msg text.msg] log.u.old])
      core(rooms.st (~(put by rooms.st) room.msg u.old))
    ::
        %joined-room
      core(rooms.st (~(put by rooms.st) room.msg [(silt users.msg) ~]))
    ::
        %left-room
      core(rooms.st (~(del by rooms.st) room.msg))
    ::
        %user-joined
      =/  old  (~(get by rooms.st) room.msg)
      ?~  old  core
      core(rooms.st (~(put by rooms.st) room.msg u.old(users (~(put in users.u.old) user.msg))))
    ::
        %user-left
      =/  old  (~(get by rooms.st) room.msg)
      ?~  old  core
      core(rooms.st (~(put by rooms.st) room.msg u.old(users (~(del in users.u.old) user.msg))))
    ::
        %room-list
      =/  top=(list [name=@t users=@ud])
        %+  scag  300
        %+  sort  rooms.msg
        |=([a=[name=@t users=@ud] b=[name=@t users=@ud]] (gth users.a users.b))
      core(room-list.st top)
    ::
        %privileged            core(vips.st (silt users.msg))
        %privileges            core(vip-left.st seconds.msg)
        %wishlist-interval     core(wish-gap.st (mul ~s1 (max 60 seconds.msg)))
        %excluded              core(banned.st phrases.msg)
        %cant-connect-to-peer  core
        %other                 core
    ==
  ::
  ++  answer
    |=  [user=@t token=@ud query=@t]
    ^+  core
    ?:  =(me.st user)  core
    ?:  %+  lien  seen.st
        |=  [u=@t t=@ud at=@da]
        &(=(u user) =(t token) (lth now.env (add at ~s30)))
      core
    =.  seen.st  (scag 300 `_seen.st`[[user token now.env] seen.st])
    =/  hits=(list file)
      %+  murn  ~(tap by shares.st)
      |=  [path=@t data=octs]
      ^-  (unit file)
      ?.  (match:slsk query path)  ~
      ?:  (lien banned.st |=(b=@t !=(~ (find (low b) (low path)))))  ~
      `[path p.data '' ~]
    ?~  hits  core
    =/  free=?  (lth active slots.st)
    %+  want  user
    [%peer ~[[%search-reply me.st token hits free 0 (lent line.st)]]]
  ::
  ++  plan
    |=  [user=@t pur=purpose]
    ^-  (unit conn)
    ?-    -.pur
        %peer
      :-  ~
      :*  user  |
          :-  (en-init:slsk [%peer-init me.st %'P' 0])
          (turn msgs.pur en-peer:slsk)
          ~  ~  now.env  [0 0]  [%peer ~]
      ==
    ::
        %offer
      =/  u  (~(get by ups.st) token.pur)
      ?~  u  ~
      =/  data  (~(get by shares.st) path.u.u)
      ?~  data  ~
      :-  ~
      :*  user  |
          :~  (en-init:slsk [%peer-init me.st %'P' 0])
              (en-peer:slsk [%transfer-request 1 token.pur path.u.u p.u.data])
          ==
          ~  `token.pur  now.env  [0 0]  [%peer ~]
      ==
    ::
        %file
      :-  ~
      :*  user  |
          :~  (en-init:slsk [%peer-init me.st %'F' 0])
              (u32:slsk token.pur)
          ==
          ~  `token.pur  now.env  [0 0]  [%up-init token.pur]
      ==
    ==
  ::
  ::  peers
  ::
  ++  hear-peer
    |=  [cid=@ud new=octs]
    ^+  core
    =/  con  (~(get by conns.st) cid)
    ?~  con  (hang (cid-path cid))
    =/  =conn  u.con(at now.env)
    ?-    -.mode.conn
        ?(%peer %distrib)
      =.  conns.st  (~(put by conns.st) cid conn(buf (append:slsk buf.conn new)))
      (frames cid)
    ::
        %down-init
      =.  buf.conn  (append:slsk buf.conn new)
      ?:  (lth p.buf.conn 4)
        core(conns.st (~(put by conns.st) cid conn))
      =/  token=@ud  (cut 3 [0 4] q.buf.conn)
      =/  rest=octs  [(sub p.buf.conn 4) (rsh [3 4] q.buf.conn)]
      =/  inc  (~(get by incoming.st) token)
      ?~  inc
        (hang (cid-path cid))
      =.  incoming.st  (~(del by incoming.st) token)
      =.  downs.st  (~(put by downs.st) [user path]:u.inc [size.u.inc %moving ''])
      =.  conns.st
        %+  ~(put by conns.st)  cid
        conn(buf [0 0], mode [%down user.u.inc path.u.inc size.u.inc 0 ~])
      =.  core  (give (cid-path cid) (u64:slsk 0))
      ?:  &(=(0 p.rest) !=(0 size.u.inc))  core
      (hear-peer cid rest)
    ::
        %down
      =,  mode.conn
      =/  now=@ud  (add got p.new)
      =/  all=(list octs)  [new bits]
      ?:  (lth now size)
        core(conns.st (~(put by conns.st) cid conn(mode [%down user path size now all])))
      =/  data=octs  [size (end [3 size] (can 3 (flop all)))]
      =.  files.st  (~(put by files.st) [user path] data)
      =.  downs.st  (~(put by downs.st) [user path] [size %done ''])
      =.  conns.st  (~(put by conns.st) cid conn(mode [%down user path size now ~]))
      =.  core  (emit [%save-download user path data])
      (hang (cid-path cid))
    ::
        %up-init
      =.  buf.conn  (append:slsk buf.conn new)
      ?:  (lth p.buf.conn 8)
        core(conns.st (~(put by conns.st) cid conn))
      =/  offset=@ud  (cut 3 [0 8] q.buf.conn)
      =/  token=@ud  token.mode.conn
      =/  u  (~(get by ups.st) token)
      =?  ups.st  ?=(^ u)  (~(put by ups.st) token u.u(status %moving))
      =.  conns.st  (~(put by conns.st) cid conn(buf [0 0], mode [%up token offset]))
      (pace cid)
    ::
        %up  core
    ==
  ::
  ++  frames
    |=  cid=@ud
    ^+  core
    =/  con  (~(get by conns.st) cid)
    ?~  con  core
    ?:  &((gte p.buf.u.con 4) (gth (cut 3 [0 4] q.buf.u.con) max-frame))
      =.  conns.st  (~(put by conns.st) cid u.con(buf [0 0]))
      (hang (cid-path cid))
    =/  got  (take-frame:slsk buf.u.con)
    ?~  got  core
    =.  conns.st  (~(put by conns.st) cid u.con(buf rest.u.got))
    =.  core
      ?+    -.mode.u.con  core
          %peer
        ?:  &((gte p.msg.u.got 4) =(5 (cut 3 [0 4] q.msg.u.got)))
          (unzip user.u.con [(sub p.msg.u.got 4) (rsh [3 4] q.msg.u.got)])
        =/  msg  (mule |.((de-peer:slsk active-inf msg.u.got)))
        ?:  ?=(%| -.msg)  core
        (on-peer cid user.u.con p.msg)
      ::
          %distrib
        =/  msg  (mule |.((de-distrib:slsk msg.u.got)))
        ?:  ?=(%| -.msg)  core
        (on-distrib cid p.msg)
      ==
    (frames cid)
  ::
  ++  on-distrib
    |=  [cid=@ud msg=distrib]
    ^+  core
    =/  con  (~(get by conns.st) cid)
    ?~  con  core
    ?.  ?=(%distrib -.mode.u.con)  core
    ?-    -.msg
        %other  core
        %branch-level
      core(conns.st (~(put by conns.st) cid u.con(level.mode level.msg)))
    ::
        %branch-root
      core(conns.st (~(put by conns.st) cid u.con(root.mode user.msg)))
    ::
        %search
      ?:  &(?=(^ parent.st) !=(u.parent.st cid))  core
      =.  core  ?^(parent.st core (adopt cid))
      (answer user.msg token.msg query.msg)
    ==
  ::
  ++  adopt
    |=  cid=@ud
    ^+  core
    =/  con  (~(get by conns.st) cid)
    ?~  con  core
    ?.  ?=(%distrib -.mode.u.con)  core
    =.  parent.st  `cid
    =.  core  (tell [%branch-level +(level.mode.u.con)])
    =.  core  (tell [%branch-root root.mode.u.con])
    =.  core  (tell [%have-no-parent |])
    =/  rest=(list @ud)
      %+  murn  ~(tap by conns.st)
      |=  [k=@ud v=conn]
      ?.  &(?=(%distrib -.mode.v) !=(k cid))  ~
      `k
    |-  ^+  core
    ?~  rest  core
    =.  core  (hang (cid-path i.rest))
    $(rest t.rest)
  ::
  ++  pace
    |=  cid=@ud
    ^+  core
    =/  con  (~(get by conns.st) cid)
    ?~  con  core
    ?.  ?=(%up -.mode.u.con)  core
    =/  u  (~(get by ups.st) token.mode.u.con)
    ?~  u  (hang (cid-path cid))
    =/  data  (~(get by shares.st) path.u.u)
    ?~  data  (hang (cid-path cid))
    =/  sent=@ud  sent.mode.u.con
    ?:  (gte sent p.u.data)  core
    =/  len=@ud  (min (max 4.096 (div rate.st 4)) (sub p.u.data sent))
    =.  conns.st
      (~(put by conns.st) cid u.con(mode [%up token.mode.u.con (add sent len)]))
    =.  core  (give (cid-path cid) [len (cut 3 [sent len] q.u.data)])
    ?:  (gte (add sent len) p.u.data)  core
    (wait /pace/(scot %ud cid) pace-time)
  ::
  ++  active
    ^-  @ud
    (lent (skip ~(val by ups.st) |=(=up ?=(%queued status.up))))
  ::
  ++  next-up
    ^+  core
    ?:  (gte active slots.st)  core
    =/  all=(list @ud)  line.st
    ?~  all  core
    =/  token=@ud  i.all
    =.  line.st  t.all
    =/  u  (~(get by ups.st) token)
    ?~  u  next-up
    =.  ups.st  (~(put by ups.st) token u.u(status %asked, since now.env))
    =.  core  (want user.u.u [%offer token])
    next-up
  ::
  ++  drop-up
    |=  token=@ud
    ^+  core
    =.  ups.st  (~(del by ups.st) token)
    =.  line.st  (skip line.st |=(t=@ud =(t token)))
    next-up
  ::
  ++  on-peer
    |=  [cid=@ud user=@t msg=peer]
    ^+  core
    ?+    -.msg  core
        %search-reply
      =/  token=@ud  token.result.msg
      =/  sea  (~(get by searches.st) token)
      ?~  sea  core
      ?:  (gte (lent hits.u.sea) max-hits)
        (hang (cid-path cid))
      =/  rest=(list result)
        (skip hits.u.sea |=(r=result =(user.r user.result.msg)))
      =.  hits.u.sea  (scag 500 `(list result)`[result.msg rest])
      core(searches.st (~(put by searches.st) token u.sea))
    ::
        %shares-reply  core
    ::
        %shares-request
      =/  by-dir=(jar @t file)
        %+  roll  ~(tap by shares.st)
        |=  [[path=@t data=octs] acc=(jar @t file)]
        =/  [dir=@t name=@t]  (dir-of:slsk path)
        (~(add ja acc) dir [name p.data '' ~])
      (say-peer cid [%shares-reply ~(tap by by-dir)])
    ::
        %info-request
      %+  say-peer  cid
      [%info-reply 'urbit %slsk (grubbery)' slots.st (lent line.st) (lth active slots.st)]
    ::
        %transfer-request
      ?.  =(1 dir.msg)
        (say-peer cid [%transfer-reply token.msg | 'Cancelled'])
      ?.  (~(has by downs.st) [user path.msg])
        (say-peer cid [%transfer-reply token.msg | 'Cancelled'])
      =.  incoming.st  (~(put by incoming.st) token.msg [user path.msg size.msg])
      =.  downs.st  (~(put by downs.st) [user path.msg] [size.msg %ready ''])
      (say-peer cid [%transfer-reply token.msg & ''])
    ::
        %queue-upload
      =/  data  (~(get by shares.st) path.msg)
      ?~  data
        (say-peer cid [%upload-denied path.msg 'File not shared.'])
      ?:  %+  lien  ~(val by ups.st)
          |=(=up &(=(user user.up) =(path.msg path.up)))
        core
      =/  token=@ud  next.st
      =.  next.st  +(next.st)
      ?:  (lth active slots.st)
        =.  ups.st  (~(put by ups.st) token [user path.msg %asked now.env])
        (say-peer cid [%transfer-request 1 token path.msg p.u.data])
      =.  ups.st  (~(put by ups.st) token [user path.msg %queued now.env])
      =.  line.st
        ?.  (~(has in vips.st) user)
          (snoc line.st token)
        =/  [head=(list @ud) tail=(list @ud)]
          %+  skid  line.st
          |=  t=@ud
          =/  u  (~(get by ups.st) t)
          ?~(u | (~(has in vips.st) user.u.u))
        :(weld head ~[token] tail)
      core
    ::
        %transfer-reply
      =/  u  (~(get by ups.st) token.msg)
      ?~  u  core
      ?.  ok.msg
        (drop-up token.msg)
      (want user [%file token.msg])
    ::
        %folder-request
      =/  files=(list file)
        %+  murn  ~(tap by shares.st)
        |=  [path=@t data=octs]
        ^-  (unit file)
        =/  [dir=@t name=@t]  (dir-of:slsk path)
        ?.  =(dir dir.msg)  ~
        `[name p.data '' ~]
      (say-peer cid [%folder-reply token.msg dir.msg files])
    ::
        %place-request
      =/  place=@ud
        =/  i=@ud  1
        =/  rest=(list @ud)  line.st
        |-  ^-  @ud
        ?~  rest  0
        =/  u  (~(get by ups.st) i.rest)
        ?:  &(?=(^ u) =(user user.u.u) =(path.msg path.u.u))  i
        $(rest t.rest, i +(i))
      (say-peer cid [%place-reply path.msg place])
    ::
        %upload-denied
      =/  old  (~(get by downs.st) [user path.msg])
      ?~  old  core
      core(downs.st (~(put by downs.st) [user path.msg] u.old(status %failed, note reason.msg)))
    ::
        %upload-failed
      =/  old  (~(get by downs.st) [user path.msg])
      ?~  old  core
      ?:  ?=(%done status.u.old)  core
      core(downs.st (~(put by downs.st) [user path.msg] u.old(status %failed, note 'upload failed')))
    ::
        %place-reply
      =/  old  (~(get by downs.st) [user path.msg])
      ?~  old  core
      ?.  ?=(%asked status.u.old)  core
      =/  note=@t  (cat 3 'place ' (scot %ud place.msg))
      core(downs.st (~(put by downs.st) [user path.msg] u.old(status %queued, note note)))
    ==
  --
--
