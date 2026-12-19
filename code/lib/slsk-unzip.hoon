::  slsk-unzip: zlib inflate by way of urwasm (uses grubbery's wasm-lia)
::
/<  blob  /lib/slsk-inflate-wasm.hoon
|%
++  inflate
  |=  [zip=octs cap=@ud]
  ^-  (unit octs)
  (run blob %$ zip cap)
::
++  run
  |=  [bin=octs hint=term zip=octs cap=@ud]
  ^-  (unit octs)
  =/  m  (script:lia-sur:wasm octs ,~)
  =/  arr  (arrows:wasm ,~)
  =/  [yil=yield:m *]
    %-  (run-once:wasm octs ,~)
    :+  [bin [~ ~]]  hint
    ^-  form:m
    ;<  src=@  try:m  (call-1:arr 'inbuf' ~[p.zip])
    ?:  =(0 src)  fail:m
    ;<  ~  try:m  (memwrite:arr src p.zip q.zip)
    ;<  len=@  try:m  (call-1:arr 'inflate' ~[p.zip cap])
    ?:  =(0xffff.ffff len)  fail:m
    ;<  dst=@  try:m  (call-1:arr 'outbuf' ~)
    ;<  res=octs  try:m  (memread:arr dst len)
    (return:m res)
  ?.  ?=(%0 -.yil)  ~
  `p.yil
--
