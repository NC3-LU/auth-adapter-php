<?php

declare(strict_types=1);

namespace Nc3\AuthAdapter;

enum AuthFailureReason: string
{
    case Expired = 'expired';
    case Audience = 'audience';
    case Nonce = 'nonce';
    case Tenant = 'tenant';
    case Signature = 'signature';
    case IdpUnreachable = 'idp-unreachable';
}
