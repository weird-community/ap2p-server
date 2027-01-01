(ns structured-errors-cljs.core
  "The mechanism behind a structured error taxonomy: every error is an
`ex-info` whose data carries a `:type` keyword, and a library or service
owns exactly one set of such keywords. This namespace holds what every
taxonomy needs and nothing that belongs to one of them: the typed
constructor, the three argument-check shapes with their exact message
templates, the strict and the loose reading of an error's data, the
`describe` summary and the `cause-message` walk. Every function takes the
caller's own `:type` keyword (or its set of keywords) as an argument; the
library never chooses a keyword for the caller and never re-keys an error.

Pure: no I/O, no interop beyond `ex-info` itself. The library's own
argument checks fail as an `ex-info` of type
`:structured-errors-cljs/argument-error` (data `:function`, `:argument`,
`:expected`, `:received`), thrown synchronously."
  (:require [clojure.string :as str]))

;; ---------------------------------------------------------------------------
;; The library's own argument errors
;; ---------------------------------------------------------------------------

(defn- own-argument-error
  "An `ex-info` of type `:structured-errors-cljs/argument-error`. FUNCTION
is a symbol, ARGUMENT a keyword, EXPECTED a short description, RECEIVED
the value. Returns the error (does not throw)."
  [function argument expected received]
  (ex-info (str (name function) ": " (name argument) " must be " expected
                ", got " (pr-str received))
           {:type :structured-errors-cljs/argument-error
            :function function
            :argument argument
            :expected expected
            :received received}))

(defn- named?
  "True when X is a string or carries a name (a keyword or a symbol)."
  [x]
  (or (string? x) (keyword? x) (symbol? x)))

(defn- require!
  "Throws the library's own argument error for FUNCTION's ARGUMENT unless
(PRED VALUE) holds; EXPECTED describes what was expected. Returns nil."
  [function argument expected pred value]
  (when-not (pred value)
    (throw (own-argument-error function argument expected value))))

;; ---------------------------------------------------------------------------
;; Constructors
;; ---------------------------------------------------------------------------

(defn typed-error
  "An `ex-info` with MESSAGE whose data is `{:type TYPE}` merged with DATA
(a map or nil; a `:type` inside DATA wins, as `merge` has it). TYPE must
be a keyword; MESSAGE is handed to `ex-info` as given (a string by
convention). Returns the error (does not throw)."
  [type message & [data]]
  (require! `typed-error :type "a keyword" keyword? type)
  (require! `typed-error :data "a map or nil" #(or (nil? %) (map? %)) data)
  (ex-info message (merge {:type type} data)))

(defn argument-data
  "The data map every argument error carries: `{:function FUNCTION
:argument ARGUMENT :expected EXPECTED :received RECEIVED}`. The values
are taken as given (FUNCTION is by convention a qualified symbol,
ARGUMENT a symbol or keyword, EXPECTED a string)."
  [function argument expected received]
  {:function function :argument argument :expected expected :received received})

(defn argument-error
  "An `ex-info` of type TYPE with MESSAGE whose data is `{:type TYPE}`
merged with `(argument-data FUNCTION ARGUMENT EXPECTED RECEIVED)`. TYPE
must be a keyword; MESSAGE is handed to `ex-info` as given. Returns the
error (does not throw)."
  [type message function argument expected received]
  (typed-error type message (argument-data function argument expected received)))

;; ---------------------------------------------------------------------------
;; Message templates
;; ---------------------------------------------------------------------------

(defn expects-message
  "The message of a failed `check-argument!`: `\"<function> expects
<argument> to be <expected>\"`, each part printed with `str`. Returns the
string."
  [function argument expected]
  (str function " expects " argument " to be " expected))

(defn expected-received-message
  "The message `\"<function>: <argument> expected <expected>, received
<received>\"`, FUNCTION and ARGUMENT printed with `str`, RECEIVED with
`pr-str`. Returns the string."
  [function argument expected received]
  (str function ": " argument " expected " expected ", received " (pr-str received)))

(defn must-be-message
  "The message of a failed `check-argument`: `\"<function>: <argument>
must be <expected>\"`, FUNCTION printed with `str`, ARGUMENT by its
`name` (ARGUMENT must be a string, keyword or symbol). Returns the
string."
  [function argument expected]
  (require! `must-be-message :argument "a string, keyword or symbol" named? argument)
  (str function ": " (name argument) " must be " expected))

(defn must-be-got-message
  "The message `\"<function>: <argument> must be <expected>, got
<received>\"`, FUNCTION and ARGUMENT by their `name` (each a string,
keyword or symbol), RECEIVED with `pr-str`. Returns the string."
  [function argument expected received]
  (require! `must-be-got-message :function "a string, keyword or symbol" named? function)
  (require! `must-be-got-message :argument "a string, keyword or symbol" named? argument)
  (str (name function) ": " (name argument) " must be " expected ", got " (pr-str received)))

(defn expected-received-error
  "The positional argument error: `(argument-error TYPE
(expected-received-message FUNCTION ARGUMENT EXPECTED RECEIVED) FUNCTION
ARGUMENT EXPECTED RECEIVED)`. Returns the error (does not throw)."
  [type function argument expected received]
  (argument-error type (expected-received-message function argument expected received)
                  function argument expected received))

(defn must-be-got-error
  "The positional argument error with the `must be ..., got ...` message:
`(argument-error TYPE (must-be-got-message FUNCTION ARGUMENT EXPECTED
RECEIVED) FUNCTION ARGUMENT EXPECTED RECEIVED)`. Returns the error (does
not throw)."
  [type function argument expected received]
  (argument-error type (must-be-got-message function argument expected received)
                  function argument expected received))

;; ---------------------------------------------------------------------------
;; The checks
;; ---------------------------------------------------------------------------

(defn check-argument!
  "Validates one argument from a boolean the caller computed. Returns nil
when OK? is truthy; otherwise throws an argument error of type TYPE whose
message is `(expects-message FUNCTION ARGUMENT EXPECTED)` and whose data
is `(argument-data FUNCTION ARGUMENT EXPECTED RECEIVED)` under `:type`.
TYPE must be a keyword."
  [type function argument expected received ok?]
  (require! `check-argument! :type "a keyword" keyword? type)
  (when-not ok?
    (throw (argument-error type (expects-message function argument expected)
                           function argument expected received))))

(defn check-argument
  "Validates one argument through a predicate. Returns VALUE when (PRED
VALUE) is truthy; otherwise throws an argument error of type TYPE whose
message is `(must-be-message FUNCTION ARGUMENT EXPECTED)` and whose data
is `(argument-data FUNCTION ARGUMENT EXPECTED VALUE)` under `:type`. TYPE
must be a keyword, PRED invokable (a function, a set or a keyword)."
  [type function argument expected pred value]
  (require! `check-argument :type "a keyword" keyword? type)
  (require! `check-argument :pred "an invokable (a function, set or keyword)" ifn? pred)
  (if (pred value)
    value
    (throw (argument-error type (must-be-message function argument expected)
                           function argument expected value))))

;; ---------------------------------------------------------------------------
;; Reading an error
;; ---------------------------------------------------------------------------

(defn own-error-data
  "The strict reading: the `ex-data` of E when its `:type` is one of
TYPES (a set of keywords), else nil. A non-`ex-info` value, an `ex-info`
without `:type` and an `ex-info` of another taxonomy all read as nil.
Returns the data map or nil."
  [types e]
  (require! `own-error-data :types "a set of keywords" set? types)
  (let [data (ex-data e)]
    (when (contains? types (:type data)) data)))

(defn any-error-data
  "The loose reading: the `ex-data` of E whenever its `:type` is a
keyword, whatever taxonomy it belongs to, else nil. Returns the data map
or nil."
  [e]
  (let [data (ex-data e)]
    (when (keyword? (:type data)) data)))

(defn own-error-type
  "`(:type (own-error-data TYPES E))`: E's `:type` keyword when it is one
of TYPES, else nil."
  [types e]
  (:type (own-error-data types e)))

(defn any-error-type
  "`(:type (any-error-data E))`: E's `:type` keyword whatever taxonomy it
belongs to, else nil."
  [e]
  (:type (any-error-data e)))

(defn describe
  "A report of any thrown value E without a stack trace: `{:type
kw-or-nil :message string :data map}`. `:type` is the `:type` of E's
ex-data (nil when there is none), `:message` is `(ex-message e)` or
`(str e)` when that is nil, `:data` is the ex-data without `:type`,
`:cause` and `:received` (an empty map when E has no data). Returns the
map."
  [e]
  (let [data (ex-data e)]
    {:type (:type data)
     :message (or (ex-message e) (str e))
     :data (dissoc (or data {}) :type :cause :received)}))

(defn cause-message
  "The message of the deepest entry of E's `:cause` chain, or E's own
message when it has no `:cause`; blank when neither exists. Follows
`(:cause (ex-data e))` at most MAX-DEPTH times (default 8) and stops at
a value that is its own cause, so a cycle terminates. The message of the
final entry is `(ex-message e)`, else the string itself when the entry is
a string, else `(str e)`, trimmed. MAX-DEPTH must be a non-negative
integer. Returns the string."
  ([e] (cause-message e 8))
  ([e max-depth]
   (require! `cause-message :max-depth "a non-negative integer" nat-int? max-depth)
   (loop [e e depth 0]
     (let [cause (:cause (ex-data e))]
       (if (and cause (< depth max-depth) (not (identical? cause e)))
         (recur cause (inc depth))
         (str/trim (str (or (ex-message e) (when (string? e) e) (str e)))))))))
