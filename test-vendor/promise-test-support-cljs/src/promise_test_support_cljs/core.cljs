(ns promise-test-support-cljs.core
  "Shared promesa test helpers: they hand a promise's outcome over as a
plain value, so a test can bind it in a `p/let` and assert on it. The
four helpers exist because of three promesa 12 facts: a rejection
handler (`p/catch`, or the second callback of a two-callback `.then`)
that RETURNS an error is coerced back into a rejection, so a two-callback
`.then` on a rejected promise stays rejected; a `p/then` handler
returning an error resolves with it; and `(p/resolved nil)` is one shared
object. A test that binds a rejection through a `catch` or a
two-callback `.then` aborts its `p/let` body and runs zero assertions
while passing; these helpers never do.

Every helper validates its argument before anything else and fails as an
`ex-info` of type `:promise-test-support-cljs/argument-error` (data
`:function`, `:argument`, `:expected`, `:received`): the asynchronous
helpers reject with it, the synchronous one throws it."
  (:require [promesa.core :as p]))

(defn- argument-error
  "An `ex-info` of type `:promise-test-support-cljs/argument-error`.
FUNCTION is a symbol, ARGUMENT a keyword, EXPECTED a short description,
RECEIVED the value. Returns the error (does not throw)."
  [function argument expected received]
  (ex-info (str (name function) ": " (name argument) " must be " expected
                ", got " (pr-str received))
           {:type :promise-test-support-cljs/argument-error
            :function function
            :argument argument
            :expected expected
            :received received}))

(defn- promise-like?
  "True when X carries a callable `then`: a native promise, a promesa
promise or any thenable."
  [x]
  (and (some? x) (fn? (.-then x))))

(defn resolved
  "A fresh resolved promise of VALUE (never promesa's shared resolved-nil
object). Any VALUE is accepted, nil included. Returns a promise resolving
to VALUE."
  [value]
  (p/create (fn [resolve _] (resolve value))))

(defn rejection
  "A promise resolving to the error PROMISE rejects with, or `:resolved`
when it resolves. Built with `p/create` and a plain resolve: a `catch`
handler (or the rejection callback of a two-callback `.then`) RETURNING
an error is coerced back into a rejection, so a two-callback `.then` on a
rejected promise keeps it rejected and neither can hand an error over as
a value.

PROMISE must be promise-like (carry a `then` method); otherwise the result
rejects with an `:promise-test-support-cljs/argument-error`. Returns a
promise resolving to the rejection value (any value, usually an `ex-info`
or a `js/Error`) or to the keyword `:resolved`."
  [promise]
  (if (promise-like? promise)
    (p/create (fn [resolve _]
                (.then promise (fn [_] (resolve :resolved)) (fn [e] (resolve e)))))
    (p/rejected (argument-error `rejection :promise
                                "a promise (a value with a then method)" promise))))

(defn failure
  "Promise of the ex-data of what (F) rejects with (plus `:message`), or
`{:unexpected-success v}` when it resolves. (F) may return a promise or a
value, or throw synchronously: a synchronous throw counts as a rejection.
A rejection value without ex-data (a plain `js/Error`) yields
`{:message <its message>}`.

F must be a function; otherwise the result rejects with an
`:promise-test-support-cljs/argument-error`. Returns a promise resolving
to a map."
  [f]
  (if (fn? f)
    (-> (p/do (f))
        (p/then (fn [v] {:unexpected-success v}))
        (p/catch (fn [e] (resolved (assoc (ex-data e) :message (ex-message e))))))
    (p/rejected (argument-error `failure :f "a function" f))))

(defn thrown
  "The value thrown by (F), nil when it returns normally. Synchronous:
a function that returns a rejected promise returns normally, so `thrown`
of it is nil (use `rejection` or `failure` for promises).

F must be a function; otherwise `thrown` itself throws an
`:promise-test-support-cljs/argument-error`. Returns the thrown value or
nil."
  [f]
  (when-not (fn? f)
    (throw (argument-error `thrown :f "a function" f)))
  (try (f) nil (catch :default e e)))
