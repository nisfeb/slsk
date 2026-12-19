/+  *test, *slsk-types, slsk, eng=slsk-engine
|%
++  mk-env
  ^-  env:eng
  [~zod ~2026.12.19..12.00.00 `@uvJ`0xdead.beef ~]
::
++  test-login-ip-and-connect
  =/  st=state:eng  fresh-state:eng
  =^  e1  st  abet:(poke:~(. run:eng mk-env st ~) [%login 'alice' 'secret' .127.0.0.1 2.242])
  =^  e2  st  abet:(on-mach-connected:~(. run:eng mk-env st ~) /server)
  =/  ok-body=octs
    (frame:slsk (u32:slsk 1) ~[(yes:slsk &) (join:slsk (str:slsk 'hi')) (u32:slsk .127.0.0.1)])
  =^  e3  st  abet:(on-mach-received:~(. run:eng mk-env st ~) /server ok-body)
  ;:  weld
    (expect-eq !>(~[[%mach-connect /server [%if .127.0.0.1 2.242]]]) !>(e1))
    (expect-eq !>(1) !>((lent e2)))
    (expect-eq !>(%on) !>(status.st))
    (expect-eq !>('alice') !>(me.st))
  ==
::
++  test-login-ship-deterministic
  =/  st=state:eng  fresh-state:eng
  =^  e1  st  abet:(poke:~(. run:eng mk-env st ~) [%login-ship 'server.slsknet.org' 2.242])
  =/  p1=@t  pass.st
  =^  *   st  abet:(poke:~(. run:eng mk-env st ~) [%logout ~])
  =^  e2  st  abet:(poke:~(. run:eng mk-env st ~) [%login-ship 'server.slsknet.org' 2.242])
  ;:  weld
    (expect-eq !>('~zod') !>(me.st))
    (expect-eq !>(p1) !>(pass.st))
    (expect-eq !>(%dns) !>(status.st))
    (expect-eq !>(~[[%dns 'server.slsknet.org']]) !>(e1))
    (expect-eq !>(~[[%dns 'server.slsknet.org']]) !>(e2))
  ==
::
++  test-dns-answer-and-login
  =/  body=@t  '{"Status":0,"Answer":[{"name":"server.slsknet.org","type":1,"TTL":60,"data":"208.76.170.59"}]}'
  =/  ip  (dns-answer:eng body)
  (expect-eq !>(`.208.76.170.59) !>(ip))
::
++  test-share-download-and-json
  =/  st=state:eng  fresh-state:eng
  =^  *   st  abet:(poke:~(. run:eng mk-env st ~) [%login 'alice' 'pw' .127.0.0.1 2.242])
  =^  *   st  abet:(on-mach-connected:~(. run:eng mk-env st ~) /server)
  =/  ok-body=octs
    (frame:slsk (u32:slsk 1) ~[(yes:slsk &) (join:slsk (str:slsk 'hi')) (u32:slsk .127.0.0.1)])
  =^  *   st  abet:(on-mach-received:~(. run:eng mk-env st ~) /server ok-body)
  ::  share a file
  =^  es  st  abet:(poke:~(. run:eng mk-env st ~) [%share 'urbit\\hello.txt' [5 'hello']])
  ::  start a search
  =^  eq  st  abet:(poke:~(. run:eng mk-env st ~) [%search 'bach'])
  ::  parse json command
  =/  jon=json  (need (de:json:html '{"cmd":"search","query":"mozart"}'))
  =/  cmd=command  (cmd-json:eng jon)
  ::  render state json
  =/  sjon=json  (state-json:eng ~zod st ~ ~ ~)
  ;:  weld
    (expect-eq !>(1) !>(~(wyt by shares.st)))
    (expect-eq !>(1) !>(~(wyt by searches.st)))
    (expect-eq !>([%search 'mozart']) !>(cmd))
    (expect-eq !>(%o) !>(-.sjon))
    (expect-eq !>(&) !>((lien es |=(ef=effect ?=(%save-share -.ef)))))
    (expect-eq !>(1) !>((lent eq)))
  ==
::
++  test-download-completion-emits-save
  =/  st=state:eng  fresh-state:eng
  =.  status.st  %on
  =.  downs.st  (~(put by downs.st) ['bob' 'dir\\song.mp3'] [4 %asked ''])
  =.  incoming.st  (~(put by incoming.st) 77 ['bob' 'dir\\song.mp3' 4])
  =.  conns.st
    (~(put by conns.st) 1 ['bob' & ~ ~ ~ ~2026.12.19..12.00.00 [0 0] [%down-init ~]])
  ::  token 77 (4 bytes LE) + 4 bytes payload 'DATA'
  =/  chunk=octs  (join:slsk ~[(u32:slsk 77) [4 'DATA']])
  =^  efs  st  abet:(on-mach-received:~(. run:eng mk-env st ~) /c/1 chunk)
  ;:  weld
    (expect-eq !>(`[4 'DATA']) !>((~(get by files.st) ['bob' 'dir\\song.mp3'])))
    (expect-eq !>(`[4 %done '']) !>((~(get by downs.st) ['bob' 'dir\\song.mp3'])))
    (expect-eq !>(&) !>((lien efs |=(ef=effect =(ef [%save-download 'bob' 'dir\\song.mp3' [4 'DATA']])))))
    (expect-eq !>(%'suite1.flac') !>((grub-name:eng 'Music\\Bach\\Suite1.flac')))
    (expect-eq !>(%'my-song--01-.mp3') !>((grub-name:eng 'Dir\\My Song (01).mp3')))
  ==
--
