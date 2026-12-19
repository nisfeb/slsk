/+  *test, szlib=slsk-zlib
|%
++  test-fixed-and-stored
  =/  raw=octs  [23 0x6f.6c6c.6568.206f.6c6c.6568.206f.6c6c.6568.206f.6c6c.6568]
  =/  zip=octs  [16 0xb108.0368.0127.40c8.57c9.c9cd.48cb.da78]
  ;:  weld
    (expect-eq !>(raw) !>((expand:szlib zip)))
    (expect-eq !>(raw) !>((expand:szlib (store:szlib raw))))
  ==
::
++  test-incremental-step
  =/  raw=octs  [100 (fil 3 100 'z')]
  =/  zip=octs  (store:szlib raw)
  =/  f=flow:szlib  (begin:szlib zip)
  =.  f  (step:szlib f 16)
  =.  f
    |-
    ?.  live.f  f
    $(f (step:szlib f 16))
  (expect-eq !>(raw) !>((whole:szlib f)))
::
++  test-zeros-deflate
  =/  zip=octs  [30 0x7900.eb10.00eb.d77c.0000.0244.8058.5ee3.7cf6.cf20.020c.0000.01a1.c6ed.9c78]
  =/  out=octs  (expand:szlib zip)
  ;:  weld
    (expect-eq !>(3.011) !>(p.out))
    (expect-eq !>(out) !>((expand:szlib (store:szlib out))))
    (expect-eq !>(0x78) !>((rsh [3 (dec (met 3 q.out))] q.out)))
  ==
--
