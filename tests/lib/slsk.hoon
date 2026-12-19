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
  ::  exact 4-byte zero-length frame kills take-frame lth->lte on p.buf < 4
  =/  z0  (take-frame:slsk [4 0])
  ::  3-byte buffer returns ~
  =/  s3  (take-frame:slsk [3 0])
  ;:  weld
    (expect-eq !>(4) !>(p.msg.u.t1))
    (expect-eq !>(32) !>((cut 3 [0 4] q.msg.u.t1)))
    (expect-eq !>(64) !>((cut 3 [0 4] q.msg.u.t2)))
    (expect-eq !>(0) !>(p.rest.u.t2))
    (expect-eq !>(`[[0 0] [0 0]]) !>(z0))
    (expect-eq !>(~) !>(s3))
  ==
::
++  test-server-decode
  =/  login-ok=octs
    (join:slsk ~[(u32:slsk 1) (yes:slsk &) (join:slsk (str:slsk 'welcome')) (u32:slsk .1.2.3.4)])
  =/  peer-addr=octs
    (join:slsk ~[(u32:slsk 3) (join:slsk (str:slsk 'alice')) (u32:slsk .10.0.0.1) (u32:slsk 2.234)])
  ::  room-list where n < (lent names): kills drop =(0 n)
  =/  rl-short-n=octs
    %-  join:slsk
    :~  (u32:slsk 64)
        (u32:slsk 2)
        (join:slsk (str:slsk 'a'))
        (join:slsk (str:slsk 'b'))
        (u32:slsk 1)
        (u32:slsk 10)
        (u32:slsk 20)
    ==
  ::  room-list where (lent names) < n: kills drop ?=(~ names)
  =/  rl-short-names=octs
    %-  join:slsk
    :~  (u32:slsk 64)
        (u32:slsk 1)
        (join:slsk (str:slsk 'only'))
        (u32:slsk 2)
        (u32:slsk 7)
        (u32:slsk 8)
    ==
  ;:  weld
    (expect-eq !>([%login-ok 'welcome' .1.2.3.4 '' |]) !>((de-server:slsk login-ok)))
    (expect-eq !>([%peer-address 'alice' .10.0.0.1 2.234]) !>((de-server:slsk peer-addr)))
    (expect-eq !>([%room-list ~[['a' 10]]]) !>((de-server:slsk rl-short-n)))
    (expect-eq !>([%room-list ~[['only' 7]]]) !>((de-server:slsk rl-short-names)))
  ==
::
++  test-peer-roundtrip-and-transfer-reply
  =/  res=result  ['alice' 42 ~[['music\\track.flac' 1.234 'flac' ~[[0 320] [1 180]]]] & 50.000 0]
  =/  wire=octs  (en-peer:slsk [%search-reply res])
  =/  got  (need (take-frame:slsk wire))
  =/  dec=peer  (de-peer:slsk ~ msg.got)
  ::  transfer-reply ok=& with trailing bytes (kills drop ok)
  =/  tr-ok-trail=octs
    (join:slsk ~[(u32:slsk 41) (u32:slsk 9) (yes:slsk &) (join:slsk (str:slsk 'extra'))])
  ::  transfer-reply ok=| with 0 remaining bytes (kills drop =(0 (left r)))
  =/  tr-no-empty=octs
    (join:slsk ~[(u32:slsk 41) (u32:slsk 10) (yes:slsk |)])
  ::  transfer-reply ok=| with reason string
  =/  tr-no-why=octs
    (join:slsk ~[(u32:slsk 41) (u32:slsk 11) (yes:slsk |) (join:slsk (str:slsk 'Denied'))])
  ;:  weld
    (expect-eq !>([%search-reply res]) !>(dec))
    (expect-eq !>([%transfer-reply 9 & '']) !>((de-peer:slsk ~ tr-ok-trail)))
    (expect-eq !>([%transfer-reply 10 | '']) !>((de-peer:slsk ~ tr-no-empty)))
    (expect-eq !>([%transfer-reply 11 | 'Denied']) !>((de-peer:slsk ~ tr-no-why)))
  ==
::
++  test-match-and-dir-of
  ;:  weld
    (expect-eq !>(&) !>((match:slsk 'bach cello' 'Music\\Bach - Cello Suites.flac')))
    (expect-eq !>(|) !>((match:slsk 'bach -cello' 'Music\\Bach - Cello Suites.flac')))
    (expect-eq !>(&) !>((match:slsk 'bach -piano' 'Music\\Bach - Cello Suites.flac')))
    (expect-eq !>(['Music\\Bach' 'suite.flac']) !>((dir-of:slsk 'Music\\Bach\\suite.flac')))
    (expect-eq !>(['' 'plain.mp3']) !>((dir-of:slsk 'plain.mp3')))
  ==
::
++  test-decoder-fuzz
  =/  rng  ~(. og 0x515f.f00d)
  =/  codes=(list @ud)
    ~[1 3 5 7 13 14 15 16 17 18 22 26 41 64 69 92 93 102 104 160 1.001 9.999]
  =/  pcodes=(list @ud)
    ~[4 5 9 15 16 36 37 40 41 43 44 46 50 51 999]
  =|  i=@ud
  =|  acc=@ud
  |-  ^-  tang
  ?:  =(i 40)
    (expect-eq !>(&) !>((lte acc 160)))
  =^  len  rng  (rads:rng 48)
  =^  raw  rng  (raws:rng (mul 8 len))
  =/  sc=@ud  (snag (mod i (lent codes)) codes)
  =/  pc=@ud  (snag (mod i (lent pcodes)) pcodes)
  =/  smsg=octs  (join:slsk ~[(u32:slsk sc) [len raw]])
  =/  pmsg=octs  (join:slsk ~[(u32:slsk pc) [len raw]])
  =/  dmsg=octs  (join:slsk ~[(u8:slsk (mod i 6)) [len raw]])
  ::  ensure decoders either parse cleanly or crash cleanly inside mule
  =/  rs  (mule |.((de-server:slsk smsg)))
  =/  rp  (mule |.((de-peer:slsk ~ pmsg)))
  =/  rd  (mule |.((de-distrib:slsk dmsg)))
  =/  rt  (take-frame:slsk [len raw])
  =.  acc  :(add acc ?:(?=(%& -.rs) 1 0) ?:(?=(%& -.rp) 1 0) ?:(?=(%& -.rd) 1 0) ?:(?=(^ rt) 1 0))
  $(i +(i))
--
