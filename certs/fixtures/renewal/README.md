The fixture contains the Directory Store written by the certificate renewal law
at commit `76d56ead63bbff3df834a509505735c0e77a25f1`, using seed `bootstrap-bc88102a`.
All identities and keys belong to the synthetic model in that law.

To reproduce it, return from `renewal_survives_restart` just before calculating
`elapsed` when `minute == 6u64 && !early`. Bind `d` to an empty directory.
Encode the resulting Store files in filename order as a Hirsel
`List[(String, Bytes)]` and record the SHA-256 of the first PEM chain in the law.
The CA has accepted the second finalize and the next poll is due at minute seven.
