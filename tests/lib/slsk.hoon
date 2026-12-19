/+  *test, *slsk-types, slsk
|%
++  test-frame-roundtrip
  =/  f1=octs  (en-server:slsk [%ping ~])
  =/  f2=octs  (en-server:slsk [%room-list ~])
  =/  both=octs  (append:slsk f1 f2)
  =/  t1  (take-frame:slsk both)
  ?~  t1  (expect-eq !>(%got) !>(%none))
  =/  t2  (take-frame:slsk rest.u.t1)
  ?~  t2  (expect-eq !>(%got) !>(%none))
  ;:  weld
    (expect-eq !>(4) !>(p.msg.u.t1))
    (expect-eq !>(32) !>((cut 3 [0 4] q.msg.u.t1)))
    (expect-eq !>(64) !>((cut 3 [0 4] q.msg.u.t2)))
    (expect-eq !>(0) !>(p.rest.u.t2))
  ==
::
++  test-server-decode
  =/  login-ok=octs
    (join:slsk ~[(u32:slsk 1) (yes:slsk &) (join:slsk (str:slsk 'welcome')) (u32:slsk .1.2.3.4)])
  =/  peer-addr=octs
    (join:slsk ~[(u32:slsk 3) (join:slsk (str:slsk 'alice')) (u32:slsk .10.0.0.1) (u32:slsk 2.234)])
  ;:  weld
    (expect-eq !>([%login-ok 'welcome' .1.2.3.4 '' |]) !>((de-server:slsk login-ok)))
    (expect-eq !>([%peer-address 'alice' .10.0.0.1 2.234]) !>((de-server:slsk peer-addr)))
  ==
::
++  test-peer-roundtrip
  =/  res=result  ['alice' 42 ~[['music\\track.flac' 1.234 'flac' ~[[0 320] [1 180]]]] & 50.000 0]
  =/  wire=octs  (en-peer:slsk [%search-reply res])
  =/  got  (need (take-frame:slsk wire))
  =/  dec=peer  (de-peer:slsk ~ msg.got)
  (expect-eq !>([%search-reply res]) !>(dec))
::
++  test-match-and-dir-of
  ;:  weld
    (expect-eq !>(&) !>((match:slsk 'bach cello' 'Music\\Bach - Cello Suites.flac')))
    (expect-eq !>(|) !>((match:slsk 'bach -cello' 'Music\\Bach - Cello Suites.flac')))
    (expect-eq !>(&) !>((match:slsk 'bach -piano' 'Music\\Bach - Cello Suites.flac')))
    (expect-eq !>(['Music\\Bach' 'suite.flac']) !>((dir-of:slsk 'Music\\Bach\\suite.flac')))
    (expect-eq !>(['' 'plain.mp3']) !>((dir-of:slsk 'plain.mp3')))
  ==
--
