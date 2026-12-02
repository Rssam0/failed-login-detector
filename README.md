# failed-login-detector

A small python script that reads a linux auth.log and points out logins that look like attacks.

I already made a simpler log counter (my log-analysis-lab repo) which just counts failed logins per IP. This one tries to actually catch patterns:

1. **brute force burst** - a lot of failed passwords from one IP in a few minutes
2. **failures then a success** - same user, same IP, lots of failures and then it gets in. this is the scary one because it means the guessing worked
3. **slow guessing** - failures spread over hours so a burst check would miss them

My windows-4625-logon-parser repo does a similar idea but for windows event logs. This one is for linux auth.log, and it checks patterns instead of only counting.

## run it

```
python3 failed_login_detector.py sample-auth.log
```

## the sample data

`sample-auth.log` is made up by me, it is not from a real machine. The IPs are documentation ranges (RFC 5737) so they don't belong to anyone. `example-output.txt` is the real output from running the script on that sample. The normal user typo'ing his password once does NOT get flagged, which I was happy about.

## how the checks work

- burst = 5+ failures from one IP inside 10 minutes
- fail-then-success = 3+ failures for the same user from the same IP, then an Accepted line
- slow guessing = 10+ failures from one IP spread over more than an hour

The thresholds are just variables at the top of the file, easy to change.

## what I learned

- auth.log timestamps have no year in them which is annoying to parse
- counting events vs detecting a pattern are very different problems
- this is a tiny version of what SIEM rules do

## not done yet

- thresholds are hardcoded
- doesn't handle ipv6
- only sshd password lines, not sudo or other services
- would be cool to alert in real time instead of reading a file after
