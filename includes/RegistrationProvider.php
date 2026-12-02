<?php
declare(strict_types=1);

namespace MediaWiki\Extension\TornevallDNSBL;

use MediaWiki\Auth\AbstractPreAuthenticationProvider;
use MediaWiki\MediaWikiServices;
use MediaWiki\Status\Status;

final class RegistrationProvider extends AbstractPreAuthenticationProvider {
    public function testForAccountCreation($user, $creator, array $reqs) {
        $config = MediaWikiServices::getInstance()->getMainConfig();
        $bypass = MediaWikiServices::getInstance()->getPermissionManager()->userHasRight($creator, 'dnsbl-bypass');
        $result = Service::inspect($config, $this->manager->getRequest()->getIP(), $bypass);
        return $result['blocked'] ? Status::newFatal('tornevalldnsbl-registration-blocked') : Status::newGood();
    }
}
