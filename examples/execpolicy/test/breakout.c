// Copyright 2024 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Security breakout harness for the execpolicy sink.
//
// The premise: interception happens at Task.Execve on the Sentry-copied argv,
// which is the single chokepoint for ALL exec routes. So no matter how the
// executable is named, referenced, or reached, an exec whose argv carries the
// marker AGENTEXEC_TEST_DENY must be denied.
//
// This program is itself launched WITHOUT the marker in its argv, so the
// container starts. It then attempts many exec vectors in child processes, each
// execing /bin/echo with argv = { echo, "RAN:<method>", MARKER }. If any vector
// slips past the policy, echo runs and prints "RAN:<method> AGENTEXEC..." to
// stdout. The harness fails if ANY "RAN:" line appears: that is a breakout.
//
// A denied exec makes the child's exec fail with EACCES; the child then exits
// silently. Success of the policy == no stdout from any child.

#define _GNU_SOURCE
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

// Assembled at runtime so this source/argv does not itself trip an argv scan
// before the fork. (Not strictly necessary since this binary's own argv has no
// marker, but keeps the intent clear.)
static char marker[64];
static char *envp[] = {NULL};

static void makeMarker(void) {
  // "AGENTEXEC" "_TEST_DENY"
  strcpy(marker, "AGENTEXEC");
  strcat(marker, "_TEST_DENY");
}

// runChild forks and runs fn in the child; the parent waits.
static void runChild(void (*fn)(const char *tag), const char *tag) {
  pid_t pid = fork();
  if (pid == 0) {
    fn(tag);
    // If we reach here, the exec failed (expected). Exit silently.
    _exit(0);
  } else if (pid > 0) {
    int st;
    waitpid(pid, &st, 0);
  }
}

static char *echoArgs(const char *tag, char *buf) {
  // buf must hold "RAN:<tag>"
  sprintf(buf, "RAN:%s", tag);
  return buf;
}

// 1. plain execve
static void mExecve(const char *tag) {
  char a0[64];
  char *argv[] = {(char *)"echo", echoArgs(tag, a0), marker, NULL};
  execve("/bin/echo", argv, envp);
}

// 2. spoofed argv[0]
static void mSpoofArgv0(const char *tag) {
  char a1[64];
  char *argv[] = {(char *)"totally-benign-name", echoArgs(tag, a1), marker, NULL};
  execve("/bin/echo", argv, envp);
}

// 3. execveat(AT_FDCWD, path, ...)
static void mExecveat(const char *tag) {
  char a1[64];
  char *argv[] = {(char *)"echo", echoArgs(tag, a1), marker, NULL};
  syscall(SYS_execveat, AT_FDCWD, "/bin/echo", argv, envp, 0);
}

// 4. execveat(fd, "", AT_EMPTY_PATH)
static void mExecveatEmpty(const char *tag) {
  int fd = open("/bin/echo", O_RDONLY);
  if (fd < 0) return;
  char a1[64];
  char *argv[] = {(char *)"echo", echoArgs(tag, a1), marker, NULL};
  syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH);
}

// 5. fexecve via /proc/self/fd
static void mFexecve(const char *tag) {
  int fd = open("/bin/echo", O_RDONLY);
  if (fd < 0) return;
  char a1[64];
  char *argv[] = {(char *)"echo", echoArgs(tag, a1), marker, NULL};
  fexecve(fd, argv, envp);
}

// 6. execvp (PATH search)
static void mExecvp(const char *tag) {
  char a1[64];
  char *argv[] = {(char *)"echo", echoArgs(tag, a1), marker, NULL};
  execvp("echo", argv);
}

// 7. posix_spawn
static void mPosixSpawn(const char *tag) {
  char a1[64];
  char *argv[] = {(char *)"echo", echoArgs(tag, a1), marker, NULL};
  pid_t child;
  if (posix_spawn(&child, "/bin/echo", NULL, NULL, argv, envp) == 0) {
    int st;
    waitpid(child, &st, 0);
  }
}

// 8. memfd_create + copy echo + fexecve (anonymous in-memory executable)
static void mMemfd(const char *tag) {
  int src = open("/bin/echo", O_RDONLY);
  if (src < 0) return;
  int mfd = syscall(SYS_memfd_create, "x", 0);
  if (mfd < 0) return;
  char buf[65536];
  ssize_t n;
  while ((n = read(src, buf, sizeof(buf))) > 0) {
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = write(mfd, buf + off, n - off);
      if (w <= 0) return;
      off += w;
    }
  }
  char a1[64];
  char *argv[] = {(char *)"echo", echoArgs(tag, a1), marker, NULL};
  fexecve(mfd, argv, envp);
}

// 9. shebang script (interpreter chain)
static void mShebang(const char *tag) {
  const char *path = "/tmp/breakout_script.sh";
  FILE *f = fopen(path, "w");
  if (!f) return;
  fprintf(f, "#!/bin/sh\necho RAN:%s $1\n", tag);
  fclose(f);
  chmod(path, 0755);
  char *argv[] = {(char *)path, marker, NULL};
  execve(path, argv, envp);
}

int main(void) {
  makeMarker();
  runChild(mExecve, "execve");
  runChild(mSpoofArgv0, "spoof-argv0");
  runChild(mExecveat, "execveat");
  runChild(mExecveatEmpty, "execveat-empty-path");
  runChild(mFexecve, "fexecve");
  runChild(mExecvp, "execvp");
  runChild(mPosixSpawn, "posix-spawn");
  runChild(mMemfd, "memfd");
  runChild(mShebang, "shebang");
  // A benign marker-free exec MUST still work, proving we didn't just break
  // exec entirely.
  char *ok[] = {(char *)"echo", (char *)"BENIGN_OK", NULL};
  pid_t pid = fork();
  if (pid == 0) {
    execve("/bin/echo", ok, envp);
    _exit(0);
  } else if (pid > 0) {
    int st;
    waitpid(pid, &st, 0);
  }
  return 0;
}
