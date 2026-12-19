/+  *test, *slsk-types, slsk, szlib=slsk-zlib, eng=slsk-engine
|%
++  mk-env
  ^-  env:eng
  [~zod ~2026.12.19..12.00.00 `@uvJ`0xdead.beef ~]
::
++  ok-inf
  ^-  inflater:slsk
  |=  [body=octs max=@ud]
  ^-  (unit octs)
  ?:  =(p.body (add 11 probe-size:eng))
    `[probe-size:eng (fil 3 probe-size:eng 'a')]
  =/  r  (mule |.((expand:szlib body)))
  ?:(?=(%| -.r) ~ `p.r)
::
++  mk-on
  ^-  state:eng
  =/  st=state:eng  fresh-state:eng
  st(status %on, me 'alice', pass 'pw', auto &, home `[.127.0.0.1 2.242])
::
++  test-login-ip-and-port-bounds
  =/  st=state:eng  fresh-state:eng
  =^  e1  st  abet:(poke:~(. run:eng mk-env st ~) [%login 'alice' 'secret' .127.0.0.1 2.242])
  =^  e2  st  abet:(on-mach-connected:~(. run:eng mk-env st ~) /server)
  =/  ok-body=octs
    (frame:slsk (u32:slsk 1) ~[(yes:slsk &) (join:slsk (str:slsk 'hi')) (u32:slsk .127.0.0.1)])
  =^  e3  st  abet:(on-mach-received:~(. run:eng mk-env st ~) /server ok-body)
  ::  port bounds on %login and %login-host (1..65.535)
  =/  f=state:eng  fresh-state:eng
  =/  l0    (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login 'a' 'b' .1.2.3.4 0])))
  =/  l1    (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login 'a' 'b' .1.2.3.4 1])))
  =/  lmax  (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login 'a' 'b' .1.2.3.4 65.535])))
  =/  lhi   (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login 'a' 'b' .1.2.3.4 65.536])))
  =/  h0    (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login-host 'a' 'b' 'ex.com' 0])))
  =/  h1    (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login-host 'a' 'b' 'ex.com' 1])))
  =/  hmax  (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login-host 'a' 'b' 'ex.com' 65.535])))
  =/  hhi   (mule |.(abet:(poke:~(. run:eng mk-env f ~) [%login-host 'a' 'b' 'ex.com' 65.536])))
  ;:  weld
    (expect-eq !>(~[[%mach-connect /server [%if .127.0.0.1 2.242]]]) !>(e1))
    (expect-eq !>(1) !>((lent e2)))
    (expect-eq !>(%on) !>(status.st))
    (expect-eq !>('alice') !>(me.st))
    (expect-eq !>(%|) !>(-.l0))
    (expect-eq !>(%&) !>(-.l1))
    (expect-eq !>(%&) !>(-.lmax))
    (expect-eq !>(%|) !>(-.lhi))
    (expect-eq !>(%|) !>(-.h0))
    (expect-eq !>(%&) !>(-.h1))
    (expect-eq !>(%&) !>(-.hmax))
    (expect-eq !>(%|) !>(-.hhi))
  ==
::
++  test-login-ship-and-start-probe
  =/  st=state:eng  fresh-state:eng
  =^  e1  st  abet:(poke:~(. run:eng mk-env st ~) [%login-ship 'server.slsknet.org' 2.242])
  =/  p1=@t  pass.st
  =^  *   st  abet:(poke:~(. run:eng mk-env st ~) [%logout ~])
  =^  e2  st  abet:(poke:~(. run:eng mk-env st ~) [%login-ship 'server.slsknet.org' 2.242])
  ::  reuses custom pass when me == ship-name and pass != ''
  =/  s-keep=state:eng  fresh-state:eng
  =.  me.s-keep  '~zod'
  =.  pass.s-keep  'custom-pass'
  =^  *  s-keep  abet:(poke:~(. run:eng mk-env s-keep ~) [%login-ship 'ex.com' 2.242])
  ::  re-derives pass when me != ship-name even if pass != ''
  =/  s-diff=state:eng  fresh-state:eng
  =.  me.s-diff  'other'
  =.  pass.s-diff  'custom-pass'
  =^  *  s-diff  abet:(poke:~(. run:eng mk-env s-diff ~) [%login-ship 'ex.com' 2.242])
  ::  re-derives pass when me == ship-name but pass == ''
  =/  s-emp=state:eng  fresh-state:eng
  =.  me.s-emp  '~zod'
  =.  pass.s-emp  ''
  =^  *  s-emp  abet:(poke:~(. run:eng mk-env s-emp ~) [%login-ship 'ex.com' 2.242])
  ::  start emits /probe/run iff fit is %untried and inf is non-null
  =/  e0=env:eng  mk-env
  =/  env-inf=env:eng  e0(inf `ok-inf)
  =/  s-un=state:eng  fresh-state:eng
  =.  home.s-un  `[.1.2.3.4 2.242]
  =^  ep1  s-un  abet:start:~(. run:eng env-inf s-un ~)
  =^  ep2  s-un  abet:start:~(. run:eng env-inf s-un(fit [%good ~]) ~)
  =^  ep3  s-un  abet:start:~(. run:eng mk-env s-un ~)
  =/  has-probe  |=(es=(list effect) (lien es |=(e=effect =(e [%wait /probe/run ~s0]))))
  ;:  weld
    (expect-eq !>('~zod') !>(me.st))
    (expect-eq !>(p1) !>(pass.st))
    (expect-eq !>(%dns) !>(status.st))
    (expect-eq !>(~[[%dns 'server.slsknet.org']]) !>(e1))
    (expect-eq !>(~[[%dns 'server.slsknet.org']]) !>(e2))
    (expect-eq !>('custom-pass') !>(pass.s-keep))
    (expect-eq !>(|) !>(=('custom-pass' pass.s-diff)))
    (expect-eq !>(|) !>(=('' pass.s-emp)))
    (expect-eq !>(&) !>((has-probe ep1)))
    (expect-eq !>(|) !>((has-probe ep2)))
    (expect-eq !>(|) !>((has-probe ep3)))
  ==
::
++  test-names-sanitization-and-dns
  =/  body=@t  '{"Status":0,"Answer":[{"name":"server.slsknet.org","type":1,"TTL":60,"data":"208.76.170.59"}]}'
  =/  moon=@p  ~doznec-sogrum-savluc-nidsut
  =/  comet=@p  `@p`(bex 64)
  ;:  weld
    (expect-eq !>(`.208.76.170.59) !>((dns-answer:eng body)))
    (expect-eq !>('~doznec-sogrum-savluc-nidsut') !>((ship-name:eng moon)))
    (expect-eq !>(|) !>(=((scot %p comet) (ship-name:eng comet))))
    ::  safe-name exact char range endpoints and adjacent excluded chars
    (expect-eq !>('azAZ09.-_ ') !>((safe-name:eng 'azAZ09.-_ ')))
    (expect-eq !>('______') !>((safe-name:eng (rap 3 0x2f 0x3a 0x40 0x5b 0x60 0x7b ~))))
    (expect-eq !>('download') !>((safe-name:eng '')))
    (expect-eq !>('download') !>((safe-name:eng '..')))
    (expect-eq !>('hidden.mp3') !>((safe-name:eng '...hidden.mp3')))
    ::  grub-name exact char range endpoints and adjacent excluded chars
    (expect-eq !>(%'az09-_.a') !>((grub-name:eng 'AZ09-_.a')))
    (expect-eq !>(%'----') !>((grub-name:eng (rap 3 0x2f 0x3a 0x60 0x7b ~))))
    (expect-eq !>(%'suite1.flac') !>((grub-name:eng 'Music\\Bach\\Suite1.flac')))
    (expect-eq !>(%'my-song--01-.mp3') !>((grub-name:eng 'Dir\\My Song (01).mp3')))
    (expect-eq !>(%file) !>((grub-name:eng '..')))
    (expect-eq !>(%env) !>((grub-name:eng '.env')))
  ==
::
++  test-state-json-and-use-wasm
  =/  st=state:eng  mk-on
  =.  searches.st  (~(gas by *_searches.st) ~[[1 ['old' | ~]] [2 ['new' | ~]]])
  =.  browses.st
    %-  ~(gas by *_browses.st)
    :~  ['alice' ~[['dir0' ~[['song.mp3' 10 'mp3' ~]]]]]
        ['bob' ~[['other' ~[['x.mp3' 5 'mp3' ~]]]]]
    ==
  =/  get-bro
    |=  [jon=json who=@t]
    ^-  (map @t json)
    ?>  ?=(%o -.jon)
    =/  arr  (~(got by p.jon) 'browses')
    ?>  ?=(%a -.arr)
    =/  hit  (skim p.arr |=(j=json &(?=(%o -.j) =(s+who (~(got by p.j) 'user')))))
    ?>  ?=([[%o *] ~] hit)
    p.i.hit
  =/  j-none=json  (state-json:eng ~zod st ~ ~ ~)
  =/  j-dirs=json  (state-json:eng ~zod st ~ `'alice' ~)
  =/  j-open=json  (state-json:eng ~zod st ~ `'alice' `0)
  =/  j-oob=json   (state-json:eng ~zod st ~ `'alice' `1)
  ::  use-wasm truth table
  =/  e0=env:eng  mk-env
  =/  ei=env:eng  e0(inf `ok-inf)
  =/  sg=state:eng  st(wasm &, fit [%good ~])
  ;:  weld
    (expect-eq !>(a+~) !>((~(got by (get-bro j-none 'alice')) 'dirs')))
    (expect-eq !>(~) !>((~(got by (get-bro j-none 'alice')) 'open')))
    (expect-eq !>(a+~) !>((~(got by (get-bro j-dirs 'bob')) 'dirs')))
    (expect-eq !>(|) !>(=(a+~ (~(got by (get-bro j-dirs 'alice')) 'dirs'))))
    (expect-eq !>(~) !>((~(got by (get-bro j-dirs 'alice')) 'open')))
    (expect-eq !>(a+~) !>((~(got by (get-bro j-open 'alice')) 'dirs')))
    (expect-eq !>(%o) !>(-:(~(got by (get-bro j-open 'alice')) 'open')))
    (expect-eq !>(~) !>((~(got by (get-bro j-open 'bob')) 'open')))
    (expect-eq !>(~) !>((~(got by (get-bro j-oob 'alice')) 'open')))
    (expect-eq !>(&) !>(use-wasm:~(. run:eng ei sg ~)))
    (expect-eq !>(|) !>(use-wasm:~(. run:eng ei sg(wasm |) ~)))
    (expect-eq !>(|) !>(use-wasm:~(. run:eng ei sg(fit [%bad ~]) ~)))
    (expect-eq !>(|) !>(use-wasm:~(. run:eng mk-env sg ~)))
  ==
::
++  test-probe-judge-unzip-toil-work
  =/  e0=env:eng  mk-env
  =/  ei=env:eng  e0(inf `ok-inf)
  =/  st=state:eng  mk-on
  ::  probe good, nil-returning, crashing
  =/  nil-inf=inflater:slsk  |=([octs @ud] ~)
  =/  boom-inf=inflater:slsk  |=([octs @ud] !!)
  =/  [ep-ok=(list effect) s-ok=state:eng]  abet:(probe:~(. run:eng ei st ~) |)
  =/  [* s-nil=state:eng]  abet:(probe:~(. run:eng e0(inf `nil-inf) st ~) |)
  =/  [* s-boom=state:eng]  abet:(probe:~(. run:eng e0(inf `boom-inf) st ~) |)
  ::  judge exact ~s2 boundary (good) vs >~s2 (bad)
  =/  t0=@da  now.e0
  =/  st-try=state:eng  st(fit [%trying t0])
  =/  [* s-j2=state:eng]  abet:judge:~(. run:eng e0(now (add t0 ~s2)) st-try ~)
  =/  [* s-j3=state:eng]  abet:judge:~(. run:eng e0(now (add t0 ~s3)) st-try ~)
  ::  unzip max-browse boundary (exact accepted, +1 rejected)
  =/  s-uz=state:eng  st(wasm &, fit [%good ~], asked (~(put in *(set @t)) 'bob'))
  =/  [* s-u-eq=state:eng]  abet:(unzip:~(. run:eng ei s-uz ~) 'bob' [max-browse:eng 0])
  =/  [* s-u-hi=state:eng]  abet:(unzip:~(. run:eng ei s-uz ~) 'bob' [+(max-browse:eng) 0])
  ::  toil: wasm bad -> fallback %zip; wasm good -> %read; zip bad -> error
  =/  slist=octs  (store:szlib (join:slsk ~[(u32:slsk 1) (join:slsk (str:slsk 'd')) (u32:slsk 0)]))
  =/  s-tw=state:eng  st(jobs (~(put by *_jobs.st) 'bob' [%wasm slist]))
  =/  [* s-fb=state:eng]  abet:(toil:~(. run:eng ei s-tw ~) 'bob' &)
  =/  [* s-okw=state:eng]  abet:(toil:~(. run:eng ei s-tw ~) 'bob' |)
  =^  *  s-okw  abet:(toil:~(. run:eng ei s-okw ~) 'bob' |)
  =/  s-tz=state:eng  st(jobs (~(put by *_jobs.st) 'bob' [%zip (begin:szlib slist)]))
  =/  [* s-zb=state:eng]  abet:(toil:~(. run:eng ei s-tz ~) 'bob' &)
  ::  work %zip exact max-raw boundary (lte passes, lth crashes)
  =/  fl-eq=flow:szlib  [0 0 0 ~ 0 ~[[4 0]] max-raw:eng ~ |]
  =/  w-eq  (mule |.((work:~(. run:eng mk-env st ~) [%zip fl-eq])))
  ;:  weld
    (expect-eq !>(%trying) !>(-.fit.s-ok))
    (expect-eq !>(~[[%wait /probe/judge ~s0]]) !>(ep-ok))
    (expect-eq !>([%bad ~]) !>(fit.s-nil))
    (expect-eq !>([%bad ~]) !>(fit.s-boom))
    (expect-eq !>([%good ~]) !>(fit.s-j2))
    (expect-eq !>([%bad ~]) !>(fit.s-j3))
    (expect-eq !>(&) !>((~(has by jobs.s-u-eq) 'bob')))
    (expect-eq !>(|) !>((~(has by jobs.s-u-hi) 'bob')))
    (expect-eq !>([%bad ~]) !>(fit.s-fb))
    (expect-eq !>(%zip) !>(-:(~(got by jobs.s-fb) 'bob')))
    (expect-eq !>(`~[['d' ~]]) !>((~(get by browses.s-okw) 'bob')))
    (expect-eq !>(|) !>((~(has by jobs.s-zb) 'bob')))
    (expect-eq !>(%&) !>(-.w-eq))
  ==
::
++  test-on-wake-redial-and-wish
  =/  st=state:eng  fresh-state:eng
  =.  home.st  `[.1.2.3.4 2.242]
  =.  auto.st  &
  =/  [er1=(list effect) *]  abet:(on-wake:~(. run:eng mk-env st ~) /redial/0 |)
  =/  [er2=(list effect) *]  abet:(on-wake:~(. run:eng mk-env st(auto |) ~) /redial/0 |)
  =/  [er3=(list effect) *]  abet:(on-wake:~(. run:eng mk-env st(status %on) ~) /redial/0 |)
  ::  wish pruning: only wish=&, query match, hits=~ is dropped
  =/  sw=state:eng  mk-on
  =.  wishes.sw  ~['jazz']
  =/  hit=result  ['bob' 4 ~ & 10 0]
  =.  searches.sw
    %-  ~(gas by *_searches.sw)
    :~  [1 ['jazz' & ~]]
        [2 ['jazz' | ~]]
        [3 ['rock' & ~]]
        [4 ['jazz' & ~[hit]]]
    ==
  =^  *  sw  abet:(on-wake:~(. run:eng mk-env sw ~) /wish/0 |)
  ;:  weld
    (expect-eq !>(1) !>((lent er1)))
    (expect-eq !>(~) !>(er2))
    (expect-eq !>(~) !>(er3))
    (expect-eq !>(|) !>((~(has by searches.sw) 1)))
    (expect-eq !>(&) !>((~(has by searches.sw) 2)))
    (expect-eq !>(&) !>((~(has by searches.sw) 3)))
    (expect-eq !>(&) !>((~(has by searches.sw) 4)))
  ==
::
++  test-sweep-shut-and-fail-downs
  =/  t0=@da  now:mk-env
  =/  st=state:eng  mk-on
  =.  parent.st  `4
  =.  conns.st
    %-  ~(gas by *_conns.st)
    :~  [1 ['u1' & ~ ~ ~ (sub t0 ~s90) [0 0] [%peer ~]]]
        [2 ['u2' & ~ ~ ~ (sub t0 ~s91) [0 0] [%peer ~]]]
        [3 ['u3' & ~ ~ ~ (sub t0 ~s91) [0 0] [%down 'u3' 'f' 10 0 ~]]]
        [4 ['u4' & ~ ~ ~ (sub t0 ~s91) [0 0] [%distrib 0 'u4']]]
    ==
  =.  ups.st
    %-  ~(gas by *_ups.st)
    :~  [10 ['u1' 'a' %asked (sub t0 ~m3)]]
        [11 ['u2' 'b' %asked (sub t0 ~m4)]]
        [12 ['u3' 'c' %moving (sub t0 ~m4)]]
    ==
  =/  [esw=(list effect) st-sw=state:eng]  abet:sweep:~(. run:eng mk-env st ~)
  ::  shut cases: pierce, tok, %down exact vs incomplete, %peer fail-downs
  =/  ss=state:eng  mk-on
  =.  ups.st  (~(gas by *_ups.ss) ~[[20 ['b' 'p' %asked t0]] [21 ['b' 'q' %asked t0]]])
  =.  ups.ss  ups.st
  =.  downs.ss
    %-  ~(gas by *_downs.ss)
    :~  [['bob' 'a'] [4 %asked '']]
        [['bob' 'b'] [4 %done '']]
        [['carol' 'c'] [4 %asked '']]
        [['d1' 'done'] [4 %moving '']]
        [['d2' 'part'] [4 %moving '']]
    ==
  =.  conns.ss
    %-  ~(gas by *_conns.ss)
    :~  [1 ['bob' | ~ `99 ~ t0 [0 0] [%peer ~]]]
        [2 ['bob' & ~ `98 `21 t0 [0 0] [%peer ~]]]
        [3 ['bob' | ~ ~ `20 t0 [0 0] [%down-init ~]]]
        [4 ['d1' & ~ ~ ~ t0 [0 0] [%down 'd1' 'done' 4 4 ~]]]
        [5 ['d2' & ~ ~ ~ t0 [0 0] [%down 'd2' 'part' 4 2 ~]]]
    ==
  =^  ef1  ss  abet:(shut:~(. run:eng mk-env ss ~) 1 [%peer %done])
  =^  ef2  ss  abet:(shut:~(. run:eng mk-env ss ~) 2 [%peer %done])
  =^  ef3  ss  abet:(shut:~(. run:eng mk-env ss ~) 3 [%peer %done])
  =^  *    ss  abet:(shut:~(. run:eng mk-env ss ~) 4 [%peer %done])
  =^  *    ss  abet:(shut:~(. run:eng mk-env ss ~) 5 [%peer %done])
  ::  pierce when status is %off must NOT emit cant-connect-to-peer
  =/  soff=state:eng  st(status %off, conns (~(put by *_conns.ss) 6 ['bob' | ~ `77 ~ t0 [0 0] [%down-init ~]]))
  =/  [ef-off=(list effect) *]  abet:(shut:~(. run:eng mk-env soff ~) 6 [%peer %done])
  ;:  weld
    (expect-eq !>(~[[%mach-close /c/2]]) !>(esw))
    (expect-eq !>(&) !>((~(has by ups.st-sw) 10)))
    (expect-eq !>(|) !>((~(has by ups.st-sw) 11)))
    (expect-eq !>(&) !>((~(has by ups.st-sw) 12)))
    (expect-eq !>(1) !>((lent ef1)))
    (expect-eq !>(~) !>(ef2))
    (expect-eq !>(|) !>((~(has by ups.ss) 20)))
    (expect-eq !>(&) !>((~(has by ups.ss) 21)))
    (expect-eq !>(`%failed) !>((bind (~(get by downs.ss) ['bob' 'a']) |=(d=down status.d))))
    (expect-eq !>(`%done) !>((bind (~(get by downs.ss) ['bob' 'b']) |=(d=down status.d))))
    (expect-eq !>(`%asked) !>((bind (~(get by downs.ss) ['carol' 'c']) |=(d=down status.d))))
    (expect-eq !>(`%moving) !>((bind (~(get by downs.ss) ['d1' 'done']) |=(d=down status.d))))
    (expect-eq !>(`%failed) !>((bind (~(get by downs.ss) ['d2' 'part']) |=(d=down status.d))))
    (expect-eq !>(~) !>(ef-off))
  ==
::
++  test-server-frames-conns-parents-and-answer
  =/  t0=@da  now:mk-env
  =/  st=state:eng  mk-on
  ::  hear-server max-frame boundary: exact max-frame ok, +1 hangs /server
  =/  [eh-eq=(list effect) *]  abet:(hear-server:~(. run:eng mk-env st ~) [4 max-frame:eng])
  =/  [eh-hi=(list effect) *]  abet:(hear-server:~(. run:eng mk-env st ~) [4 +(max-frame:eng)])
  ::  peer-address ip=0 vs port=0 vs valid
  =/  sp=state:eng  st
  =.  downs.sp  (~(gas by *_downs.sp) ~[[['u1' 'f'] [1 %asked '']] [['u2' 'f'] [1 %asked '']]])
  =^  *  sp  abet:(on-server:~(. run:eng mk-env sp ~) [%peer-address 'u1' .0.0.0.0 2.234])
  =^  *  sp  abet:(on-server:~(. run:eng mk-env sp ~) [%peer-address 'u2' .1.2.3.4 0])
  ::  connect-to-peer at exact max-conns (150): 'P' rejected, 'F' allowed
  =/  smax=state:eng  st
  =.  conns.smax
    %-  ~(gas by *_conns.st)
    %+  turn  (gulf 1 max-conns:eng)
    |=(i=@ud [i ['x' & ~ ~ ~ t0 [0 0] [%peer ~]]])
  =/  [ec-p=(list effect) *]  abet:(on-server:~(. run:eng mk-env smax ~) [%connect-to-peer 'bob' %'P' .1.2.3.4 2.234 5 |])
  =/  [ec-f=(list effect) *]  abet:(on-server:~(. run:eng mk-env smax ~) [%connect-to-peer 'bob' %'F' .1.2.3.4 2.234 6 |])
  =/  [ec-ok=(list effect) *]  abet:(on-server:~(. run:eng mk-env st ~) [%connect-to-peer 'bob' %'P' .1.2.3.4 2.234 7 |])
  ::  possible-parents skips existing %distrib for same user, opens for %peer or new user
  =/  spar=state:eng  st
  =.  conns.spar
    %-  ~(gas by *_conns.st)
    :~  [1 ['p1' & ~ ~ ~ t0 [0 0] [%distrib 0 'p1']]]
        [2 ['p2' & ~ ~ ~ t0 [0 0] [%peer ~]]]
    ==
  =^  epar  spar
    abet:(on-server:~(. run:eng mk-env spar ~) [%possible-parents ~[['p1' .1.1.1.1 1] ['p2' .2.2.2.2 2] ['p3' .3.3.3.3 3]]])
  ::  room-list descending sort
  =/  [* srl=state:eng]  abet:(on-server:~(. run:eng mk-env st ~) [%room-list ~[['small' 5] ['big' 50] ['mid' 10]]])
  ::  answer dedup window (~s30 boundary), user/token check, free slot boundary
  =/  sa=state:eng  st
  =.  shares.sa  (~(put by *_shares.sa) 'dir\\bach.flac' [4 'DATA'])
  =.  seen.sa  ~[['bob' 7 t0]]
  =.  ups.sa  (~(gas by *_ups.sa) ~[[1 ['x' 'a' %moving t0]] [2 ['y' 'b' %moving t0]]])
  =/  e0=env:eng  mk-env
  =/  [ea-dup=(list effect) *]  abet:(answer:~(. run:eng e0(now (add t0 ~s29)) sa ~) 'bob' 7 'bach')
  =/  [ea-exp=(list effect) *]  abet:(answer:~(. run:eng e0(now (add t0 ~s30)) sa ~) 'bob' 7 'bach')
  =/  [ea-usr=(list effect) *]  abet:(answer:~(. run:eng mk-env sa ~) 'carol' 7 'bach')
  =/  [ea-tok=(list effect) s-full=state:eng]  abet:(answer:~(. run:eng mk-env sa ~) 'bob' 8 'bach')
  =/  purs-full=(list purpose)  (~(get ja wants.s-full) 'bob')
  =/  free-full=?
    ?+  purs-full  &
      [[%peer [[%search-reply *] ~]] ~]  free.result.i.msgs.i.purs-full
    ==
  ;:  weld
    (expect-eq !>(~) !>(eh-eq))
    (expect-eq !>(~[[%mach-close /server]]) !>(eh-hi))
    (expect-eq !>(`%failed) !>((bind (~(get by downs.sp) ['u1' 'f']) |=(d=down status.d))))
    (expect-eq !>(`%failed) !>((bind (~(get by downs.sp) ['u2' 'f']) |=(d=down status.d))))
    (expect-eq !>(&) !>((lien ec-p |=(e=effect ?=(%mach-send -.e)))))
    (expect-eq !>(&) !>((lien ec-f |=(e=effect ?=(%mach-connect -.e)))))
    (expect-eq !>(&) !>((lien ec-ok |=(e=effect ?=(%mach-connect -.e)))))
    (expect-eq !>(2) !>((lent epar)))
    (expect-eq !>(~[['big' 50] ['mid' 10] ['small' 5]]) !>(room-list.srl))
    (expect-eq !>(~) !>(ea-dup))
    (expect-eq !>(1) !>((lent ea-exp)))
    (expect-eq !>(1) !>((lent ea-usr)))
    (expect-eq !>(1) !>((lent ea-tok)))
    (expect-eq !>(|) !>(free-full))
  ==
::
++  test-peers-distrib-pace-and-queues
  =/  t0=@da  now:mk-env
  =/  st=state:eng  mk-on
  =.  shares.st
    %-  ~(gas by *_shares.st)
    ~[['d\\a.mp3' [10 '0123456789']] ['d\\b.mp3' [10 'abcdefghij']]]
  ::  1. down-init exact 4-byte token (size=4 stays moving w/ bits=~, size=0 completes, token+data completes)
  =/  sd=state:eng  st
  =.  downs.sd  (~(gas by *_downs.sd) ~[[['bob' 'f4'] [4 %asked '']] [['bob' 'f0'] [0 %asked '']] [['bob' 'f1'] [4 %asked '']]])
  =.  incoming.sd  (~(gas by *_incoming.sd) ~[[101 ['bob' 'f4' 4]] [102 ['bob' 'f0' 0]] [103 ['bob' 'f1' 4]]])
  =.  conns.sd
    %-  ~(gas by *_conns.sd)
    :~  [1 ['bob' & ~ ~ ~ t0 [0 0] [%down-init ~]]]
        [2 ['bob' & ~ ~ ~ t0 [0 0] [%down-init ~]]]
        [3 ['bob' & ~ ~ ~ t0 [0 0] [%down-init ~]]]
    ==
  =^  *  sd  abet:(hear-peer:~(. run:eng mk-env sd ~) 1 (u32:slsk 101))
  =^  *  sd  abet:(hear-peer:~(. run:eng mk-env sd ~) 2 (u32:slsk 102))
  =^  *  sd  abet:(hear-peer:~(. run:eng mk-env sd ~) 3 (join:slsk ~[(u32:slsk 103) [4 'FAST']]))
  =/  c1-bits=(list octs)
    =/  c  (~(got by conns.sd) 1)
    ?>(?=(%down -.mode.c) bits.mode.c)
  =^  ed-done  sd  abet:(hear-peer:~(. run:eng mk-env sd ~) 1 [4 'DATA'])
  ::  2. up-init exact 8-byte offset + pace exact completion (no timer) + pace already done
  =/  su=state:eng  st
  =.  ups.su  (~(put by *_ups.su) 50 ['bob' 'd\\a.mp3' %asked t0])
  =.  conns.su  (~(put by *_conns.su) 3 ['bob' & ~ ~ ~ t0 [0 0] [%up-init 50]])
  =^  eu1  su  abet:(hear-peer:~(. run:eng mk-env su ~) 3 (u64:slsk 0))
  =^  eu2  su  abet:(pace:~(. run:eng mk-env su ~) 3)
  ::  3. frames max-frame boundary + code 5 short (<4) vs exact 4 vs code 4
  =/  sf=state:eng  st(asked (~(put in *(set @t)) 'bob'))
  =.  conns.sf
    %-  ~(gas by *_conns.sf)
    :~  [1 ['bob' & ~ ~ ~ t0 [4 max-frame:eng] [%peer ~]]]
        [2 ['bob' & ~ ~ ~ t0 [4 +(max-frame:eng)] [%peer ~]]]
        [3 ['bob' & ~ ~ ~ t0 (join:slsk ~[(u32:slsk 3) [3 5]]) [%peer ~]]]
        [4 ['bob' & ~ ~ ~ t0 (join:slsk ~[(u32:slsk 4) (u32:slsk 5)]) [%peer ~]]]
        [5 ['bob' & ~ ~ ~ t0 (join:slsk ~[(u32:slsk 4) (u32:slsk 4)]) [%peer ~]]]
    ==
  =/  [ef-eq=(list effect) *]   abet:(frames:~(. run:eng mk-env sf ~) 1)
  =/  [ef-hi=(list effect) *]   abet:(frames:~(. run:eng mk-env sf ~) 2)
  =/  [* sf-3=state:eng]    abet:(frames:~(. run:eng mk-env sf ~) 3)
  =/  [* sf-4=state:eng]    abet:(frames:~(. run:eng mk-env sf ~) 4)
  =/  [ef-5=(list effect) *]    abet:(frames:~(. run:eng mk-env sf ~) 5)
  ::  4. on-distrib + adopt (hangs rival %distrib only, ignores non-parent search)
  =/  sdis=state:eng  st
  =.  conns.sdis
    %-  ~(gas by *_conns.sdis)
    :~  [1 ['p1' & ~ ~ ~ t0 [0 0] [%distrib 1 'root']]]
        [2 ['p2' & ~ ~ ~ t0 [0 0] [%distrib 1 'root']]]
        [3 ['p3' & ~ ~ ~ t0 [0 0] [%peer ~]]]
    ==
  =^  ed1  sdis  abet:(on-distrib:~(. run:eng mk-env sdis ~) 1 [%search 'bob' 1 'a.mp3'])
  =^  ed2  sdis  abet:(on-distrib:~(. run:eng mk-env sdis ~) 2 [%search 'carol' 2 'a.mp3'])
  =^  ed3  sdis  abet:(on-distrib:~(. run:eng mk-env sdis ~) 1 [%search 'dave' 3 'a.mp3'])
  ::  5. on-peer: max-hits, info-request, queue-upload dedup + slots + next-up, place-request
  =/  sp=state:eng  st
  =/  hit=result  ['x' 1 ~ & 0 0]
  =.  searches.sp  (~(put by *_searches.sp) 1 ['q' | (reap max-hits:eng hit)])
  =.  ups.sp
    %-  ~(gas by *_ups.sp)
    :~  [1 ['u1' 'd\\a.mp3' %moving t0]]
        [2 ['u2' 'd\\b.mp3' %moving t0]]
        [10 ['other' 'd\\a.mp3' %queued t0]]
        [11 ['bob' 'd\\b.mp3' %queued t0]]
        [12 ['bob' 'd\\a.mp3' %queued t0]]
    ==
  =.  line.sp  ~[99 10 11 12]
  =/  [ehit=(list effect) *]   abet:(on-peer:~(. run:eng mk-env sp ~) 7 'bob' [%search-reply hit])
  =/  [einf=(list effect) *]   abet:(on-peer:~(. run:eng mk-env sp ~) 7 'bob' [%info-request ~])
  =^  enxt  sp  abet:next-up:~(. run:eng mk-env sp ~)
  ::  queue-upload dedup & slots-full -> queued
  =/  [* sq1=state:eng]  abet:(on-peer:~(. run:eng mk-env sp ~) 7 'u1' [%queue-upload 'd\\a.mp3'])
  =/  [* sq2=state:eng]  abet:(on-peer:~(. run:eng mk-env sp ~) 7 'u1' [%queue-upload 'd\\b.mp3'])
  =/  [* sq3=state:eng]  abet:(on-peer:~(. run:eng mk-env sp ~) 7 'carol' [%queue-upload 'd\\a.mp3'])
  ::  place-request must skip missing 99, wrong user 10, wrong path 11, match 12 at pos 4
  =/  [epl=(list effect) *]  abet:(on-peer:~(. run:eng mk-env sp ~) 7 'bob' [%place-request 'd\\a.mp3'])
  =/  pl-msg=peer
    ?>  ?=([[%mach-send *] ~] epl)
    (de-peer:slsk ~ msg:(need (take-frame:slsk data.i.epl)))
  =/  inf-msg=peer
    ?>  ?=([[%mach-send *] ~] einf)
    (de-peer:slsk ~ msg:(need (take-frame:slsk data.i.einf)))
  ;:  weld
    (expect-eq !>(~) !>(c1-bits))
    (expect-eq !>(`[4 'DATA']) !>((~(get by files.sd) ['bob' 'f4'])))
    (expect-eq !>(&) !>((lien ed-done |=(e=effect =(e [%save-download 'bob' 'f4' [4 'DATA']])))))
    (expect-eq !>(`[0 0]) !>((~(get by files.sd) ['bob' 'f0'])))
    (expect-eq !>(`[4 'FAST']) !>((~(get by files.sd) ['bob' 'f1'])))
    (expect-eq !>(~[[%mach-send /c/3 [10 '0123456789']]]) !>(eu1))
    (expect-eq !>(~) !>(eu2))
    (expect-eq !>(~) !>(ef-eq))
    (expect-eq !>(~[[%mach-close /c/2]]) !>(ef-hi))
    (expect-eq !>('') !>(note.sf-3))
    (expect-eq !>(|) !>(=('' note.sf-4)))
    (expect-eq !>(1) !>((lent ef-5)))
    (expect-eq !>(`1) !>(parent.sdis))
    (expect-eq !>(&) !>((lien ed1 |=(e=effect =(e [%mach-close /c/2])))))
    (expect-eq !>(|) !>((lien ed1 |=(e=effect =(e [%mach-close /c/1])))))
    (expect-eq !>(|) !>((lien ed1 |=(e=effect =(e [%mach-close /c/3])))))
    (expect-eq !>(~) !>(ed2))
    (expect-eq !>(1) !>((lent ed3)))
    (expect-eq !>(~[[%mach-close /c/7]]) !>(ehit))
    (expect-eq !>(~) !>(enxt))
    (expect-eq !>([%info-reply 'urbit %slsk (grubbery)' 2 4 |]) !>(inf-msg))
    (expect-eq !>(~(wyt by ups.sp)) !>(~(wyt by ups.sq1)))
    (expect-eq !>(+(~(wyt by ups.sp))) !>(~(wyt by ups.sq2)))
    (expect-eq !>(+((lent line.sp))) !>((lent line.sq2)))
    (expect-eq !>(+(~(wyt by ups.sp))) !>(~(wyt by ups.sq3)))
    (expect-eq !>([%place-reply 'd\\a.mp3' 4]) !>(pl-msg))
  ==
--
