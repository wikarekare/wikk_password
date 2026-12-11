#!/usr/local/bin/ruby
require "minitest/autorun"
require 'wikk_configuration'
require 'openssl'
require 'digest/sha2'
require 'base64'
require_relative '../lib/wikk_password.rb'

class TestWikkPassword < Minitest::Test
  def setup
    @test_password = 'bewaretheidesofmarch'
    @initial_password_file = <<~PWD
      rob:$aes256$cxpzz9BMCOvyqfyngashHA==$Z9qOyqgMa4V7ffnI0NOjIhPv+ObAfhC0vyNPXoR5bbw=
      paul:$aes256$cxpzz9BMCOvyqfyngashHA==$9fvi6HvsXzc1jmkoIrKf0Q==
      arthur:$ct$$ClearTextPasswd
      des:iv2znaS/6eSJw
      md5:$1$erj3mvc3$/N8..cKHAdKuiDPa1Ju5F1
      sha256:$5$VHp3Nc4siV2ujQYz$.0sy2MuMtM9KRHxcqUKfvEaqFnDhFtZskPBotvuE1FA
      sha512:$6$2.wis0LWdIA6672L$el2WeN3rk4c9gTEZOt1miLgAVLHIOURNQESma2cUm/OCWQYvxKIo3fqSlKfr.H1MufURRrFLn5OTh52JnZ.He.
    PWD

    @passwd_file = __dir__ + '/conf/passwd'
    @conf_file = __dir__ + '/conf/test.js'

    @hash_as_conf = {
      "passwordFile": "#{@passwd_file}",
      "encryption": "aes256",
      "key": "kzyE95G6OTkvteywPkhvP0Y9RhM8tZxQMnCOTH7LXrA="
    }

    @intial_json_conf_file = <<~JSON
      {
        "passwordFile": "#{@passwd_file}",
        "encryption": "aes256", //"none"
        "key": "kzyE95G6OTkvteywPkhvP0Y9RhM8tZxQMnCOTH7LXrA="
      }
    JSON


    # Create initial password file (passwd), to ensure it hasn't been altered by later tests.
    File.open(@passwd_file, 'w+') { |fd| fd.write(@initial_password_file) }
    # Create test config file (test.js)
    File.open(@conf_file, 'w+') { |fd| fd.write(@intial_json_conf_file) }

    @conf = WIKK::Configuration.new(__dir__ + '/conf/test.js')
  end

  # ************  Get user record for rob  ************
  def test_user_rob
    rob = WIKK::Password.new('rob', @conf)
    assert_equal 'rob' , rob.user
    assert_equal '$aes256$cxpzz9BMCOvyqfyngashHA==$Z9qOyqgMa4V7ffnI0NOjIhPv+ObAfhC0vyNPXoR5bbw=', rob.password
    assert rob.valid?(@test_password)
  end

  # ************  Adding user astra  ************
  def test_add_user_entry
    astra_pwd = 'givemefliberty'
    begin
      WIKK::Password.add_user('astra', astra_pwd, @conf)
    rescue IndexError => e
      warn e
    end
    astra = WIKK::Password.new('astra', @conf)
    assert_equal 'astra' , astra.user
    assert astra.valid?(astra_pwd)
  end

  # ************  Adding user paul, who already exists in password file  ************
  def test_add_user_conflict
    paul_password = 'orgivemecash'
    assert_raises(IndexError) do
      WIKK::Password.add_user('paul', paul_password, @conf)
    end
  end

  # ************  Adding user ben, with empty password  ************
  def test_add_user_empty_password
    ben_passwd = ''
    assert_raises(ArgumentError) do
      WIKK::Password.add_user('ben', ben_passwd, @conf)
    end
  end

  # ************  Adding user ben, with nil password  ************
  def test_add_user_nil_password
    ben_passwd = nil
    assert_raises(ArgumentError) do
      WIKK::Password.add_user('ben', ben_passwd, @conf)
    end
  end

  # ************ Test passwd + hash ****************
  def test_challenge_response
    rob = WIKK::Password.new('rob', @conf)
    challenge = WIKK::AES_256.gen_key_to_s
    test_digest = Digest::SHA256.digest(@test_password + challenge).unpack1('H*')

    # Check with the instance method
    assert rob.valid_sha256_response?(challenge, test_digest)
    # Check with the class method
    assert WIKK::Password.valid_sha256_response?('rob', @conf, challenge, test_digest)
  end

  # ************ Test with hashed version of the config, rather than using a file. *********************
  def test_hashed_config_file
    # ************  Create a user rachel  ************
    rachel = WIKK::Password.new('rachel', @hash_as_conf, true)
    # ************  Set rachel's  password to test_password ************
    rachel.set_password(@test_password)
    assert rachel.valid?(@test_password)
    # ************  Save rachel's entry to password file ************
    rachel.save
  end

  # ************  Get user record for arthur and check password
  def test_clear_txt_password
    arthur = WIKK::Password.new('arthur', @conf)
    assert arthur.valid?('ClearTextPasswd')
  end

  # ************  set user password for user des using DES  ************
  def test_des_password
    @conf.encryption = 'DES'
    des = WIKK::Password.new('des', @conf)
    des.set_password(@test_password)
    assert des.valid?(@test_password)
  end

  # ************  set user password for user md5 MD5   ************
  def test_md5
    @conf.encryption = 'MD5'
    md5 = WIKK::Password.new('md5', @conf)
    md5.set_password(@test_password)
    assert md5.valid?(@test_password)
  end

  # ************  set user password for user sha256 using SHA256  ************
  def test_sha256
    @conf.encryption = 'SHA256'
    sha256 = WIKK::Password.new('sha256', @conf)
    sha256.set_password(@test_password)
    assert sha256.valid?(@test_password)
  end

  # ***********  set user password for user sha512 using SHA512  ************
  def test_sha512
    @conf.encryption = 'SHA512'
    sha512 = WIKK::Password.new('sha512', @conf)
    sha512.set_password(@test_password)
    assert sha512.valid?(@test_password)
  end
end
