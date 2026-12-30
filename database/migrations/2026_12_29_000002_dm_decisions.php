<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: who decides about the data of an API (dm_decider), what they were asked (dm_question, and dm_question_link
 * for the links that open a question without an account), and every yes and no with its reason and date (dm_yes).
 *
 * Numbers of services, roles, users and contacts are kept without foreign keys: what somebody said stays readable when
 * the record is gone. Times are UTC, days are `2026-12-28` in the time zone of the server. All tables start empty.
 */
return new class extends Migration {
    public function up(): void
    {
        if (!Schema::hasTable('dm_decider')) {
            Schema::create('dm_decider', function (Blueprint $t) {
                $t->bigIncrements('id');
                $t->unsignedInteger('service_id');
                $t->unsignedBigInteger('contact_id');
                $t->unsignedInteger('named_by_id')->nullable();
                $t->dateTime('named_at');

                $t->unique(['service_id', 'contact_id'], 'dm_decider_service_contact_unique');
                $t->index('contact_id', 'dm_decider_contact_index');
            });
        }
        if (!Schema::hasTable('dm_question')) {
            Schema::create('dm_question', function (Blueprint $t) {
                $t->bigIncrements('id');
                $t->unsignedInteger('service_id');
                $t->unsignedBigInteger('contact_id');
                $t->unsignedInteger('asked_by_id')->nullable();
                $t->string('asked_by', 120)->nullable();
                $t->string('what_for', 200)->nullable();
                $t->longText('items');
                $t->longText('answers')->nullable();
                $t->string('state', 16);
                $t->dateTime('answer_by');
                $t->dateTime('asked_at');
                $t->dateTime('reminded_at')->nullable();
                $t->dateTime('deputy_told_at')->nullable();
                $t->dateTime('answered_at')->nullable();
                $t->unsignedBigInteger('answered_by_id')->nullable();
                $t->string('answered_by', 255)->nullable();
                $t->string('how', 16)->nullable();
                $t->string('said_on', 10)->nullable();
                $t->unsignedInteger('recorded_by_id')->nullable();
                // some of the answer waits for an administrator
                $t->boolean('waits')->default(false);
                $t->dateTime('applied_at')->nullable();
                $t->string('applied_by', 120)->nullable();
                // why an answer could not be taken
                $t->string('problem', 16)->nullable();
                // the yes this question asks for again
                $t->unsignedBigInteger('yes_id')->nullable();
                $t->string('change_id', 64)->nullable();

                $t->index(['state', 'answer_by'], 'dm_question_state_index');
                $t->index('service_id', 'dm_question_service_index');
            });
        }
        if (!Schema::hasTable('dm_question_link')) {
            Schema::create('dm_question_link', function (Blueprint $t) {
                $t->bigIncrements('id');
                $t->unsignedBigInteger('question_id');
                $t->unsignedBigInteger('contact_id');
                $t->string('token_digest', 64);
                $t->dateTime('made_at');
                $t->dateTime('expires_at');
                $t->dateTime('mailed_at')->nullable();
                $t->dateTime('opened_at')->nullable();

                $t->unique('token_digest', 'dm_question_link_token_unique');
                $t->index('question_id', 'dm_question_link_question_index');
            });
        }
        if (!Schema::hasTable('dm_yes')) {
            Schema::create('dm_yes', function (Blueprint $t) {
                $t->bigIncrements('id');
                $t->string('who', 32);
                $t->unsignedInteger('service_id');
                $t->string('class', 64);
                $t->string('answer', 32);
                $t->string('why', 200)->nullable();
                $t->string('by_name', 120);
                $t->unsignedBigInteger('contact_id')->nullable();
                $t->unsignedInteger('user_id')->nullable();
                $t->string('how', 16);
                $t->string('said_on', 10);
                $t->string('until', 10)->nullable();
                $t->longText('places');
                $t->unsignedBigInteger('question_id')->nullable();
                $t->dateTime('made_at');
                $t->dateTime('asked_again_at')->nullable();
                $t->dateTime('ended_at')->nullable();
                $t->string('ended_by', 120)->nullable();

                $t->index(['service_id', 'who'], 'dm_yes_service_who_index');
                $t->index(['ended_at', 'until'], 'dm_yes_until_index');
            });
        }
    }

    public function down(): void
    {
        foreach (['dm_yes', 'dm_question_link', 'dm_question', 'dm_decider'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
