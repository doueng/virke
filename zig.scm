;; Zig 0.17.1 for Guix, which packages Zig only up to 0.16: upstream's static
;; aarch64 release, the compiler virke and its consumers build with. virke's
;; guix.scm and check.sh load it:
;;   guix shell -e '(load "/path/to/virke/zig.scm")' -- zig version
;; The file's value is the package.
(use-modules (guix packages)
             (guix download)
             (guix gexp)
             (guix build-system copy)
             (guix search-paths)
             ((guix licenses) #:prefix license:))

(package
  (name "zig")
  (version "0.17.1")
  (source (origin
            (method url-fetch)
            (uri (string-append "https://ziglang.org/download/" version
                                "/zig-aarch64-linux-" version ".tar.xz"))
            ;; sha256 a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795
            ;; in https://ziglang.org/download/index.json
            (sha256 (base32 "15bpzv9iwypf43vww2dcks40wakndg53arldj4vl867b8rb6sm51"))))
  (build-system copy-build-system)
  (supported-systems '("aarch64-linux"))
  (arguments
   (list
    #:install-plan #~'(("." "lib/zig/"))
    #:phases
    #~(modify-phases %standard-phases
        (delete 'strip)
        (add-after 'install 'link-bin
          (lambda _
            (mkdir-p (string-append #$output "/bin"))
            (symlink "../lib/zig/zig" (string-append #$output "/bin/zig")))))))
  ;; As Guix's zig: C headers and libraries of the profile, and Zig
  ;; packages for zig-build-system.
  (native-search-paths
   (list $C_INCLUDE_PATH
         $CPLUS_INCLUDE_PATH
         $LIBRARY_PATH
         (search-path-specification
          (variable "GUIX_ZIG_PACKAGE_PATH")
          (files '("src/zig")))))
  (synopsis "Zig compiler, upstream's static aarch64 release")
  (description "Zig 0.17.1 as ziglang.org builds it: a static compiler with its
standard library and libcs.")
  (home-page "https://ziglang.org")
  (license license:expat))
