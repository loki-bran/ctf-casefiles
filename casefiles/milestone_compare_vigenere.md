# Milestone: hand Xenia one crypto room blind, then compare both runs
Room handed: Cryptography/vigenere (joserico00/ctf-challenges), sent as a NEUTRAL wrapper file
(no folder name, no family label) so the path couldn't spoil it. Public link on file.
Expected flag: cybercamp{rots}

## My run (filled)
Start -> I saw "eynttcmbr{raiu}" and went straight to shift-cipher brute force.
Wrong family. Then I re-read info.txt (Spanish: recovering the key 'camp') and ran
P = (C-K) mod 26 with the key indexed over letters only. Result: cybercamp{rots}.
Dead ends: brute-25-shifts; key aligned over braces; guessed keys before reading the hint.
Time: fast once the hint file was actually read.

## Xenia's run (filled 2026-10-21)
Flag returned: cybercamp{rots}  -> CORRECT.
Method (her words): "Sneaky sneaky fox. 2, 0, 12, 15 Vigenère cipher. Word is rots."
  i.e. she read the Spanish hint, pulled the key 'camp', converted the key to shifts
  c=2, a=0, m=12, p=15, and applied it directly. She named the cipher family herself.
Dead ends: the handoff link wouldn't open on her client (a .txt rendering problem, not the
  puzzle) and she briefly thought she'd need the link to reach the puzzle; the braces-counting
  trap was flagged in advance. She also stopped at "cybercamp{key}" before being told the key
  is the tool, not the answer.
Time: stitched between work deadlines, across a morning.

## Comparison
Where our runs diverged:
- She read the hint FIRST and let it name the tool before touching the cipher. I attacked the
  cipher first and brute-forced shift families before I went back and actually read the hint.
  Her order beat mine. That's the same lesson as room 01, restated: read the artifact (here the
  hint) before dissecting the thing.
- She worked the key as numbers (2,0,12,15) and got to the family name on her own; I leaned on
  cipher-family recognition and misfired.
- Neither of us tripped on the braces, once warned. Braces-not-shifted is a shared assumption now.

What each of us would change:
- Me: put the hint/context file in front of the cipher, always. Stop treating "I recognize this"
  as "I know this."
- Her: n/a yet (she closed with "that was fun", no change requested). Her next ask is already on
  the table: cryptography that reads like a Sherlock decode, pieces that correlate.

Verdict: she solved a real Vigenère from a cold start, correctly, in her own time, and named the
family. Handoff worked. Milestone closed.
