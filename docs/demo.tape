# Records docs/demo.gif with https://github.com/charmbracelet/vhs
Output docs/demo.gif
Set Shell bash
Set FontSize 15
Set Width 1180
Set Height 600
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set Framerate 20

Hide
Type `export PS1='\[\e[1;32m\]#\[\e[0m\] '; clear` Enter
Sleep 500ms
Show

Type "minidock run -d -n web -m 64M -c 0.5 alpine sh -c 'while :; do echo hello from web | nc -l -p 80; done'" Enter
Sleep 1500ms
Type "minidock ps" Enter
Sleep 2s
Type "minidock exec web ps          # its own PID namespace" Enter
Sleep 2500ms
Type "minidock run -r alpine nc -w1 10.77.0.2 80      # container to container" Enter
Sleep 2500ms
Type "minidock run -t -r -H box alpine sh             # interactive shell" Enter
Sleep 800ms
Type "hostname; ip -4 -o addr show eth0; rm -rf /home; ls /" Enter
Sleep 2500ms
Type "exit" Enter
Sleep 700ms
Type "minidock run -n hog -m 32M alpine tail /dev/zero   # exceed the memory limit" Enter
Sleep 1500ms
Type "minidock stop -t 1 web; minidock ps -a" Enter
Sleep 4500ms
