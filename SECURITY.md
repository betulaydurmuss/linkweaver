# Security

## Reporting a problem

Please report a vulnerability privately through GitHub
[security advisories](https://github.com/betulaydurmuss/linkweaver/security/advisories/new)
rather than in an issue. Say what you ran, on which capture if you can share
one, and what happened. You will get an answer within a week.

## What linkweaver touches

- linkweaver reads capture files, standard input or a file that is still
  growing. It never opens a raw socket, never talks to a switch and never
  sends a frame. It writes nothing except the files `linkweaver demo` and
  `linkweaver learn -o` are asked to create.
- The panel listens on 127.0.0.1:8770 by default. Any other address needs
  `-listen-any` and a token (`-token` or `LINKWEAVER_TOKEN`); the token is
  compared in constant time and every API answer is marked `no-store`.
- The page is served with a strict Content Security Policy: no inline
  script, no inline style, no outside origin.
- Uploads are limited in size (`-max-upload`, 0 turns them off) and are
  read in memory, never written to disk.

## Untrusted input

- Every length in a capture record, an LLDP or CDP TLV and a BPDU is
  checked before it is used; a record is at most 256 KiB. A frame that
  cannot be read is counted as `malformed` for its sender and creates no
  device.
- Segments, speakers, findings, seconds of activity, root changes kept for
  each bridge and senders of unreadable frames are all bounded (4 096
  segments, 16 384 speakers, 2 048 findings, four hours of seconds, 64
  root changes, 1 024 senders), and what is dropped is counted.
- Names, descriptions, platforms and software versions come from the
  network and are always shown as text, in the terminal, in Markdown and
  in the panel.

## What a capture holds

Discovery frames name every switch, its software version, its management
addresses and how it is wired. linkweaver keeps everything in its own
process and sends it nowhere. Treat the captures, the reports and the
panel as you would treat the network's drawings.
