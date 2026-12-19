/+  *test, szlib=slsk-zlib
|%
++  test-fixed-and-stored
  =/  raw=octs  [23 0x6f.6c6c.6568.206f.6c6c.6568.206f.6c6c.6568.206f.6c6c.6568]
  =/  zip=octs  [16 0xb108.0368.0127.40c8.57c9.c9cd.48cb.da78]
  ;:  weld
    (expect-eq !>(raw) !>((expand:szlib zip)))
    (expect-eq !>(raw) !>((expand:szlib (store:szlib raw))))
    (expect-eq !>([0 0]) !>((expand:szlib (store:szlib [0 0]))))
  ==
::
++  test-incremental-step-and-trim
  =/  raw=octs  [100 (fil 3 100 'z')]
  =/  zip=octs  (store:szlib raw)
  =/  f=flow:szlib  (begin:szlib zip)
  =.  f  (step:szlib f 16)
  =.  f
    |-
    ?.  live.f  f
    $(f (step:szlib f 16))
  ::  two 8-byte stored blocks: step by 8 must stop at tot=8 while live=&
  =/  two=octs
    [32 0xc904.6022.6867.6665.6463.6261.fff7.0008.0138.3736.3534.3332.31ff.f700.0800.0178]
  =/  f2=flow:szlib  (step:szlib (begin:szlib two) 8)
  ::  fixed block stepped by 5 must stop at exact tot=5
  =/  fix=octs  [16 0xb108.0368.0127.40c8.57c9.c9cd.48cb.da78]
  =/  f3=flow:szlib  (step:szlib (begin:szlib fix) 5)
  ::  empty stored stream: trim with n=0, keep=0 must leave old=~
  =/  f4=flow:szlib  (step:szlib (begin:szlib (store:szlib [0 0])) 16)
  ::  exact bit boundary: pos == mul 8 len.f at room exhaustion
  =/  ex-end=octs  [8 0x984.c261.309a.0178]
  =/  f5=flow:szlib  (step:szlib (begin:szlib ex-end) 5)
  ;:  weld
    (expect-eq !>(raw) !>((whole:szlib f)))
    (expect-eq !>(8) !>(tot.f2))
    (expect-eq !>(&) !>(live.f2))
    (expect-eq !>([16 '12345678abcdefgh']) !>((expand:szlib two)))
    (expect-eq !>(5) !>(tot.f3))
    (expect-eq !>(&) !>(live.f3))
    (expect-eq !>(~) !>(old.f4))
    (expect-eq !>(5) !>(tot.f5))
  ==
::
++  test-zeros-and-backref-boundaries
  =/  zip=octs  [30 0x7900.eb10.00eb.d77c.0000.0244.8058.5ee3.7cf6.cf20.020c.0000.01a1.c6ed.9c78]
  =/  out=octs  (expand:szlib zip)
  ::  gap == add n.f got (1 byte emitted, copy len=3 gap=1 -> 'aaaa')
  =/  gap1=octs  [10 0x8501.ce03.0002.044b.0178]
  ;:  weld
    (expect-eq !>(3.011) !>(p.out))
    (expect-eq !>(out) !>((expand:szlib (store:szlib out))))
    (expect-eq !>(0x78) !>((rsh [3 (dec (met 3 q.out))] q.out)))
    (expect-eq !>([4 'aaaa']) !>((expand:szlib gap1)))
  ==
::
++  test-dynamic-huffman-and-build
  ::  dynamic block using sym 16 (repeat prev), sym 17 (repeat 0), sym 18
  =/  dyn16=octs  [26 0x5001.fc03.11af.9089.e83f.ffe8.5f1b.7ecb.2c92.4924.92db.e005.0178]
  ::  dynamic block with exact 15-bit Huffman code (tests decode lte len 15)
  =/  len15=octs  [31 0xf.000f.00ff.feff.fe0f.73ff.fe7d.acf5.6479.a8b1.22cb.2c92.4924.92db.e005.0178]
  ::  direct build sort order check: same lengths sorted by symbol, diff by length
  =/  h=huff:szlib  (build:szlib ~[2 1 2 0 1])
  ;:  weld
    (expect-eq !>([5 'EDCBA']) !>((expand:szlib dyn16)))
    (expect-eq !>([1 14]) !>((expand:szlib len15)))
    (expect-eq !>(~[1 4 0 2]) !>((rip 4 sym.h)))
  ==
::
++  test-begin-and-malformed-fuzz
  ::  exact 2-byte header succeeds in begin, 1-byte crashes
  =/  ok2  (mule |.((begin:szlib [2 0x178])))
  =/  bad1  (mule |.((begin:szlib [1 0x78])))
  ::  reserved block type=3 whose tail is a valid dynamic block must crash
  =/  bad-t3=octs  [31 0xf.000f.00ff.feff.fe0f.73ff.fe7d.acf5.6479.a8b1.22cb.2c92.4924.92db.e007.0178]
  =/  r-t3  (mule |.((expand:szlib bad-t3)))
  ::  invalid length sym 286 (s=29) must crash
  =/  bad-s=octs  [10 0x3.1c4b.0178]
  =/  r-s  (mule |.((expand:szlib bad-s)))
  ::  invalid distance code 30 (d=30) must crash
  =/  bad-d=octs  [10 0x3e.044b.0178]
  =/  r-d  (mule |.((expand:szlib bad-d)))
  ::  bad compression method (not 8) & FDICT flag set must crash
  =/  bad-cm  (mule |.((begin:szlib [2 0x179])))
  =/  bad-dict  (mule |.((begin:szlib [2 0x2078])))
  ;:  weld
    (expect-eq !>(%&) !>(-.ok2))
    (expect-eq !>(%|) !>(-.bad1))
    (expect-eq !>(%|) !>(-.r-t3))
    (expect-eq !>(%|) !>(-.r-s))
    (expect-eq !>(%|) !>(-.r-d))
    (expect-eq !>(%|) !>(-.bad-cm))
    (expect-eq !>(%|) !>(-.bad-dict))
  ==
--
