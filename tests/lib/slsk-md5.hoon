/+  *test, md5=slsk-md5
|%
++  test-md5-vectors
  ;:  weld
    (expect-eq !>('d51c9a7e9353746a6020f9602d452929') !>((hex:md5 16 'usernamepassword')))
    (expect-eq !>('d41d8cd98f00b204e9800998ecf8427e') !>((hex:md5 0 0)))
    (expect-eq !>('57edf4a22be3c955ac49da2e2107b67a') !>((hex:md5 80 (crip (zing (reap 8 "1234567890"))))))
  ==
--
