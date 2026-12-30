<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\System\Components\Post;
use DreamFactory\Core\System\Components\ServerPlace;

/**
 * E-mails about questions, each to one person. Without mail everything works as well: links are copied by hand.
 * The texts are in lang/en/decisions.php.
 */
final class Mail
{
    private static ?array $texts = null;

    /** For tests: takes the place of the mail service, with the arguments of Post::send(). */
    public static ?\Closure $sender = null;
    public static ?string $state = null;

    /** ready, not_set_up or no_address (Post::state()). */
    public static function state(): string
    {
        return self::$state ?? Post::state();
    }

    /** Sends the link of a question. @return bool whether it went out */
    public static function link(object $contact, string $text, #[\SensitiveParameter] array $link, array $values): bool
    {
        $address = ServerPlace::page('/ask/' . $link['token']);
        $sent = $address !== null && self::send($contact->email, $text, $values + ['name' => $contact->name, 'address' => $address]);
        if ($sent) {
            Links::mailed($link['id']);
        }

        return $sent;
    }

    public static function send(?string $to, string $text, #[\SensitiveParameter] array $values): bool
    {
        if (self::state() !== Post::READY || !Post::isAddress($to)) {
            return false;
        }
        try {
            (self::$sender ?? Post::send(...))([$to], self::text($text . '_subject', $values), self::text($text, $values));

            return true;
        } catch (\RuntimeException $e) {
            return false; // the reason is in the log of the application
        }
    }

    public static function text(string $name, array $values = []): string
    {
        self::$texts ??= require dirname(__DIR__, 2) . '/lang/en/decisions.php';
        $places = [];
        foreach ($values as $key => $value) {
            $places[":$key"] = (string)$value;
        }

        return strtr(self::$texts[$name], $places); // the longest name first, and nothing twice
    }

    /** "Dec 28, 2026" */
    public static function day(?string $day): string
    {
        return $day === null ? '' : gmdate('M j, Y', (int)strtotime("$day UTC"));
    }

    private function __construct()
    {
    }
}
