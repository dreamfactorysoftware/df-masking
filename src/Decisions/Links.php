<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\DB;

/**
 * Links that open a question for one person, without an account. A link holds a digest of its token, which is told once.
 * Opening it does not use it up; it ends with the question.
 */
final class Links
{
    /** @return array{id:int,contact_id:int,token:string,expires_at:string} */
    public static function make(int $question, int $contact, string $expiresAt): array
    {
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $id = (int)DB::table(Tables::QUESTION_LINK)->insertGetId([
            'question_id' => $question, 'contact_id' => $contact, 'token_digest' => hash('sha256', $token), 'made_at' => Clock::now(), 'expires_at' => $expiresAt,
        ]);

        return ['id' => $id, 'contact_id' => $contact, 'token' => $token, 'expires_at' => (string)Clock::iso($expiresAt)];
    }

    /** What an answer tells of a link. */
    public static function told(#[\SensitiveParameter] array $link): array
    {
        return array_diff_key($link, ['id' => 1]);
    }

    public static function find(#[\SensitiveParameter] string $token): ?object
    {
        return DB::table(Tables::QUESTION_LINK)->where('token_digest', hash('sha256', $token))->first();
    }

    /** Remembers when a link was opened first. */
    public static function opened(object $link): void
    {
        if ($link->opened_at === null) {
            DB::table(Tables::QUESTION_LINK)->where('id', $link->id)->whereNull('opened_at')->update(['opened_at' => Clock::now()]);
        }
    }

    public static function mailed(int $id): void
    {
        DB::table(Tables::QUESTION_LINK)->where('id', $id)->update(['mailed_at' => Clock::now()]);
    }

    private function __construct()
    {
    }
}
