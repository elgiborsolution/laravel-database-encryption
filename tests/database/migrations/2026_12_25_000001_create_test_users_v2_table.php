<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('test_users_v2', function (Blueprint $table) {
            $table->increments('id');
            $table->text('name')->nullable();
            $table->string('name_bidx', 64)->nullable()->index();
            $table->text('email');
            $table->string('email_bidx', 64)->nullable()->unique();
            $table->string('status')->default('active');
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::drop('test_users_v2');
    }
};
