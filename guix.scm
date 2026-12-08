;; virke for Guix: guix build -f guix.scm builds and tests this checkout in
;; ReleaseSafe and installs its source under src/zig/virke, where
;; zig-build-system finds a Zig dependency: a package that lists virke in its
;; native-inputs gets it through GUIX_ZIG_PACKAGE_PATH, and the
;; unpack-dependencies phase points its build.zig.zon at the store copy.
(use-modules (guix packages)
             (guix gexp)
             (guix build-system zig)
             ((guix licenses) #:prefix license:))

(define %source-dir (dirname (current-filename)))

;; Zig 0.17.1, which Guix does not package yet (zig.scm).
(define zig-0.17 (primitive-load (string-append %source-dir "/zig.scm")))

(define (source-file? file stat)
  (not (member (basename file) '(".zig-cache" "zig-out" ".jj" ".git"))))

(package
  (name "virke")
  (version "0.2.0")
  (source (local-file %source-dir "virke-checkout" #:recursive? #t #:select? source-file?))
  (build-system zig-build-system)
  (arguments
   (list
    #:zig zig-0.17
    #:zig-release-type "safe"
    #:zig-test-flags #~(list "--release=safe")
    ;; A library: the build installs nothing, the check runs its tests,
    ;; and the source is the output.
    #:install-source? #t
    #:phases
    #~(modify-phases %standard-phases
        (add-after 'configure 'use-zig-musl
          (lambda _ (unsetenv "ZIG_LIBC"))))))
  (supported-systems '("aarch64-linux"))
  (home-page "https://github.com/doueng/virke")
  (synopsis "Zig modules shared by snabb, Tern, segel, skal and roder")
  (description "virke is one Zig package with a module per body of shared code;
sys wraps the Linux system calls Zig 0.16 took out of std.posix.")
  (license license:expat))
