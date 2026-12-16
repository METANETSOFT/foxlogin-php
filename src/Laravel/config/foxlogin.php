<?php

// Fox Login (metanetsoft/foxlogin). Publish with:
//   php artisan vendor:publish --tag=foxlogin-config

return [
    // Your application's id ("app_…"): tokens of other applications are refused. Required unless
    // multi_app is true.
    'application_id' => env('FOXLOGIN_APPLICATION_ID'),

    // true for a backend that deliberately serves several of your own applications and checks
    // the token's application itself (`$request->foxUser()->audienceOrApp()`).
    'multi_app' => (bool) env('FOXLOGIN_MULTI_APP', false),

    // Your application's token_alg ("EdDSA" or "ML-DSA-44"); null accepts either.
    'algorithm' => env('FOXLOGIN_TOKEN_ALG'),

    // The cookie the token is read from when there is no "Authorization: Bearer" header; false
    // reads the header only. Laravel's EncryptCookies does not matter here: the raw Cookie
    // header is read.
    'cookie' => env('FOXLOGIN_COOKIE', 'foxlogin_token'),
];
