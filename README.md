# mac_disable_command_q

Disables the Command + Q (Windows key + Q) keyboard shortcut on Mac because I fat finger it all the time.

# Install

```cd <the directory the script is in>```

```bash disable-command-q-native-v8.sh```

Follow the prompts and enable the accessibility permission for it.

```bash "disable-command-q-native-v8.sh" --restart```

Command+Q will now be disabled, this is a permanent state that even persists through restarts and power-off, it will automatically start alongside your startup programs to ensure this.

# Uninstall


```cd <the directory the script is in>```

```bash disable-command-q-native-v8.sh --remove```

